// SPDX-License-Identifier: MIT
/* Native QTEE discovery and explicitly requested signed-TA loading. */
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif
#include <elf.h>
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <poll.h>
#include <signal.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#include <linux/tee.h>
#include <linux/goodix-fingerprint.h>
#include <linux/dma-buf.h>
#include <linux/dma-heap.h>

#include "../src/qtee-wire.h"
#define N11_ILLUMINATION "/sys/bus/mipi-dsi/devices/ae94000.dsi.0/fingerprint_hbm"
static volatile sig_atomic_t interrupted;
static void stop_capture(int signal_number) { interrupted = signal_number; }
static int report(const char *operation, int ret)
{
	if (ret == -1)
		fprintf(stderr, "%s: %s\n", operation, strerror(errno));
	else
		fprintf(stderr, "%s: TEE result %d\n", operation, ret);
	return 1;
}

static int read_version(struct vfp_transport *t, uint64_t app, uint64_t time_ms)
{
	uint8_t payload[664] = {};
	vfp_command_header(payload, 1003, 7);
	int ret = vfp_ta_command(t, app, payload, sizeof(payload), 1, time_ms);
	if (ret)
		return report("get version", ret);
	/* Print bounded printable metadata, never image/template buffers. */
	for (size_t i = 28; i < sizeof(payload);) {
		size_t first = i;
		while (i < sizeof(payload) && payload[i] >= 32 && payload[i] <= 126) i++;
		if (i - first >= 4)
			printf("version[%zu]=%.*s\n", first, (int)(i - first), payload + first);
		i++;
	}
	return 0;
}

/* Wake the secure SPI vfp_transport before SensorDetector::init/detectSensor. */
static int probe_sensor(struct vfp_transport *t, uint64_t app, uint64_t time_ms)
{
	uint8_t wake[32] = {}, prepare[40] = {}, detect[44] = {};
	uint64_t seconds = time_ms / 1000;
	uint32_t info[4];

	/* Sensor::doWakeup uses screen index 0xff and opens the secure SPI bus. */
	vfp_command_header(wake, 1002, 9);
	wake[29] = 0xff;
	int ret = vfp_ta_command(t, app, wake, sizeof(wake), 1, time_ms);
	if (ret)
		return report("sensor wakeup", ret);
	vfp_command_header(prepare, 1002, 0);
	memcpy(prepare + 32, &seconds, sizeof(seconds));
	ret = vfp_ta_command(t, app, prepare, sizeof(prepare), 2, time_ms);
	if (ret)
		return report("sensor pre-detect", ret);
	vfp_command_header(detect, 1002, 1);
	ret = vfp_ta_command(t, app, detect, sizeof(detect), 3, time_ms);
	if (ret)
		return report("sensor detect", ret);
	memcpy(info, detect + 28, sizeof(info));
	printf("sensor-info=%" PRIu32 ",%" PRIu32 ",%" PRIu32 ",%" PRIu32 "\n",
	       info[0], info[1], info[2], info[3]);
	return 0;
}

struct sensor_configuration {
	uint8_t data[480];
};

static int initialize_sensor(struct vfp_transport *t, uint64_t app, uint64_t time_ms,
			     struct sensor_configuration *returned)
{
	/* SZSensor::init: header, board config, OTP metadata and an unlocked flag. */
	uint8_t configuration[776] = {};
	vfp_command_header(configuration, 1002, 2);
	int ret = vfp_ta_command(t, app, configuration, sizeof(configuration), 4, time_ms);
	if (ret)
		return report("initialize sensor", ret);
	uint32_t display_type;
	memcpy(&display_type, configuration + 32 + 388, sizeof(display_type));
	if (returned)
		memcpy(returned->data, configuration + 32, sizeof(returned->data));
	printf("sensor-display-type=%" PRIu32 "\n", display_type);
	puts("sensor-initialized");
	return 0;
}

static int initialize_algorithm(struct vfp_transport *t, uint64_t app, uint64_t time_ms)
{
	/* SZAlgo::init: one sensor, no optional customized algorithm data. */
	uint8_t configuration[180] = {};
	uint32_t sensors = 1;
	vfp_command_header(configuration, 1001, 0);
	memcpy(configuration + 36, &sensors, sizeof(sensors));
	int ret = vfp_ta_command(t, app, configuration, sizeof(configuration), 6, time_ms);
	if (ret)
		return report("initialize algorithm", ret);
	puts("algorithm-initialized");
	return read_version(t, app, time_ms);
}

static int configure_sensor(struct vfp_transport *t, uint64_t app, uint64_t time_ms,
			    const struct sensor_configuration *configuration,
			    bool linux_enrollment)
{
	/* CustomizedSensor::getDisplayType: preserve the TA's complete board config. */
	uint8_t payload[512] = {};
	uint32_t one = 1, display_type = 5;
	const uint8_t panel_flags[] = { 1, 1, 6, 1, 7 };

	vfp_command_header(payload, 1002, 6);
	memcpy(payload + 32, configuration->data, sizeof(configuration->data));
	memcpy(payload + 32 + 192, &one, sizeof(one));
	/* Use the stock HAL's fallback when vendor.panel.display is unavailable. */
	memcpy(payload + 32 + 388, &display_type, sizeof(display_type));
	memcpy(payload + 32 + 420, panel_flags, sizeof(panel_flags));
	if (linux_enrollment) {
		/* This root-only Linux test authorizes enrollment in normal world.
		 * The setting affects our owned TA instance, not stored firmware.
		 */
		uint32_t require_hardware_token = 0;
		memcpy(payload + 32 + 28, &require_hardware_token, sizeof(require_hardware_token));
	}
	int ret = vfp_ta_command(t, app, payload, sizeof(payload), 5, time_ms);
	if (ret)
		return report("configure stock display profile", ret);
	puts("display-profile=5 (stock HAL fallback)");
	if (linux_enrollment)
		puts("enrollment-authorization=linux-root");
	return 0;
}

static int set_illumination(int fd, bool enable)
{
	const char *value = enable ? "1\n" : "0\n";
	ssize_t written;

	if (lseek(fd, 0, SEEK_SET) < 0)
		return -1;
	do {
		written = write(fd, value, 2);
	} while (written < 0 && errno == EINTR);
	if (written == 2)
		return 0;
	if (written >= 0)
		errno = EIO;
	return -1;
}

static int finish_initialization(struct vfp_transport *t, uint64_t app, uint64_t time_ms)
{
	/* InitFinishThread::threadLoop: notify the TA after sensor/algo setup. */
	uint8_t payload[28] = {};
	vfp_command_header(payload, 1000, 13);
	int ret = vfp_ta_command(t, app, payload, sizeof(payload), 7, time_ms);
	if (ret)
		return report("complete TA initialization", ret);
	puts("ta-initialization-completed");
	return 0;
}

static int await_capture_trigger(void)
{
	struct pollfd input = { .fd = STDIN_FILENO, .events = POLLIN };
	char trigger;
	int ret;

	puts("capture-ready");
	if (fflush(stdout))
		return -1;
	if (interrupted) {
		errno = ECANCELED;
		return -1;
	}
	ret = poll(&input, 1, 30000);
	if (ret < 0)
		return -1;
	if (!ret) {
		errno = ETIMEDOUT;
		return -1;
	}
	if (input.revents & (POLLERR | POLLNVAL)) {
		errno = EIO;
		return -1;
	}
	ssize_t length = read(STDIN_FILENO, &trigger, 1);
	if (length < 0)
		return -1;
	if (!length || interrupted) {
		errno = ECANCELED;
		return -1;
	}
	if (trigger != 'c') {
		errno = EINVAL;
		return -1;
	}
	return 0;
}

static int select_linux_group(struct vfp_transport *t, uint64_t app, uint64_t time_ms)
{
	/* A separate Linux namespace; never select Android's group. */
	const uint32_t group_id = 0x564d0001;
	const char root[] = "/vermeer-linux-test/";
	uint8_t group[288] = {};
	int ret;

	vfp_command_header(group, 1000, 0);
	memcpy(group + 28, &group_id, sizeof(group_id));
	memcpy(group + 32, root, sizeof(root));
	ret = vfp_ta_command(t, app, group, sizeof(group), 8, time_ms);
	printf("linux-test-group-status=%d\n", ret);
	if (ret)
		return report("select isolated test group", ret);
	return 0;
}

static int start_linux_session(struct vfp_transport *t, uint64_t app, uint64_t time_ms)
{
	const uint32_t group_id = 0x564d0001;
	uint8_t auth[48] = {};
	int ret = select_linux_group(t, app, time_ms);
	if (ret)
		return ret;
	vfp_command_header(auth, 1000, 1);
	memcpy(auth + 28, &group_id, sizeof(group_id));
	ret = vfp_ta_command(t, app, auth, sizeof(auth), 9, time_ms);
	printf("linux-test-session-status=%d\n", ret);
	return ret ? report("start isolated test session", ret) : 0;
}

static int cancel_linux_session(struct vfp_transport *t, uint64_t app, uint64_t time_ms)
{
	uint8_t cancel[28] = {};
	int ret;

	vfp_command_header(cancel, 1000, 8);
	ret = vfp_ta_command(t, app, cancel, sizeof(cancel), 10, time_ms);
	if (ret)
		return report("cancel isolated test session", ret);
	puts("linux-test-session-cancelled");
	return 0;
}

static int probe_linux_session(struct vfp_transport *t, uint64_t app, uint64_t time_ms)
{
	int status = start_linux_session(t, app, time_ms);
	if (cancel_linux_session(t, app, time_ms))
		status = 1;
	return status;
}

static int start_linux_enrollment(struct vfp_transport *t, uint64_t app, uint64_t time_ms)
{
	const uint32_t group_id = 0x564d0001;
	const uint64_t test_identity = UINT64_C(0x564d000100000001);
	uint8_t before[40] = {}, enrollment[108] = {};
	uint64_t challenge;
	int ret;

	if (select_linux_group(t, app, time_ms))
		return 1;
	vfp_command_header(before, 1000, 2);
	ret = vfp_ta_command(t, app, before, sizeof(before), 11, time_ms);
	if (ret)
		return report("prepare Linux enrollment", ret);
	memcpy(&challenge, before + 32, sizeof(challenge));
	if (!challenge) {
		errno = EPROTO;
		return report("missing enrollment challenge", -1);
	}
	vfp_command_header(enrollment, 1000, 3);
	memcpy(enrollment + 28, &group_id, sizeof(group_id));
	/* Only the fresh challenge and Linux test identity are supplied. The
	 * hardware-token check must already be disabled by configure_sensor().
	 */
	memcpy(enrollment + 34, &challenge, sizeof(challenge));
	memcpy(enrollment + 42, &test_identity, sizeof(test_identity));
	ret = vfp_ta_command(t, app, enrollment, sizeof(enrollment), 12, time_ms);
	printf("linux-test-enrollment-status=%d\n", ret);
	return ret ? report("begin Linux-authorized enrollment", ret) : 0;
}

static int finish_linux_enrollment(struct vfp_transport *t, uint64_t app, uint64_t time_ms)
{
	uint8_t after[28] = {};
	int status = cancel_linux_session(t, app, time_ms);
	vfp_command_header(after, 1000, 4);
	int ret = vfp_ta_command(t, app, after, sizeof(after), 13, time_ms);
	if (ret) {
		report("clear Linux enrollment challenge", ret);
		status = 1;
	}
	return status;
}

static int probe_linux_enrollment(struct vfp_transport *t, uint64_t app, uint64_t time_ms)
{
	int status = start_linux_enrollment(t, app, time_ms);
	if (finish_linux_enrollment(t, app, time_ms))
		status = 1;
	return status;
}

static int save_linux_template(struct vfp_transport *t, uint64_t app, uint64_t time_ms,
                               uint32_t finger_id)
{
	const uint32_t group_id = 0x564d0001;
	uint8_t payload[36] = {};
	if (!finger_id) {
		errno = EPROTO;
		return report("missing completed enrollment identifier", -1);
	}
	vfp_command_header(payload, 1000, 9);
	memcpy(payload + 28, &group_id, sizeof(group_id));
	memcpy(payload + 32, &finger_id, sizeof(finger_id));
	int ret = vfp_ta_command(t, app, payload, sizeof(payload), 15, time_ms);
	printf("linux-template-save-status=%d\n", ret);
	return ret ? report("save isolated Linux template", ret) : 0;
}

enum frame_operation { CAPTURE_IMAGE, ANALYZE_IMAGE, ENROLL_IMAGE };
struct frame_result {
	uint16_t remaining;
	uint32_t finger_id;
	bool retryable;
};

/* One image remains inside the signed TA; no image/template export or storage. */
static int capture_sensor(struct vfp_transport *t, uint64_t app, uint64_t time_ms,
			  int illumination_fd, enum frame_operation operation,
			  struct frame_result *result)
{
	uint8_t wake[32] = {}, exposure[28] = {}, prepare[28] = {}, capture[40] = {}, sleep[28] = {};
	uint32_t mode = operation == ENROLL_IMAGE ? 1 : 2;
	int ret, status = 1;
	bool illumination_attempted = false;
	if (result)
		memset(result, 0, sizeof(*result));

	/* Capture selects sensor zero; initial discovery uses the all-sensors index. */
	vfp_command_header(wake, 1002, 9);
	ret = vfp_ta_command(t, app, wake, sizeof(wake), 8, time_ms);
	if (ret) {
		report("wake capture sensor", ret);
		goto out;
	}
	/* Successful stock captures use level zero, not the constructor's default. */
	vfp_command_header(exposure, 1002, 14);
	ret = vfp_ta_command(t, app, exposure, sizeof(exposure), 9, time_ms);
	if (ret) {
		report("set capture exposure level", ret);
		goto out;
	}
	if (interrupted)
		goto out;
	illumination_attempted = true;
	if (set_illumination(illumination_fd, true)) {
		report("enable capture illumination", -1);
		goto out;
	}
	if (interrupted)
		goto out;
	vfp_command_header(capture, 1002, 3);
	memcpy(capture + 32, &mode, sizeof(mode));
	ret = vfp_ta_command(t, app, capture, sizeof(capture), 10, time_ms);
	if (ret) {
		report("capture command", ret);
		goto out;
	}
	puts("capture-command-completed; image retained in trusted application");
	status = interrupted ? 1 : 0;
	if (operation != CAPTURE_IMAGE && !interrupted) {
		uint8_t image[160] = {};
		/* Finish illumination before spending time on image processing. */
		if (set_illumination(illumination_fd, false)) {
			report("disable capture illumination", -1);
			status = 1;
			goto out;
		}
		illumination_attempted = false;
		bool enroll = operation == ENROLL_IMAGE;
		vfp_command_header(image, 1001, enroll ? 1 : 2);
		if (!enroll) {
			/* SZAlgo::authImage, with this fresh TA's empty template set. */
			uint32_t one = 1;
			memcpy(image + 36, &one, sizeof(one));
			image[88] = 2;
			int32_t unavailable = -1000;
			memcpy(image + 144, &unavailable, sizeof(unavailable));
			memcpy(image + 148, &unavailable, sizeof(unavailable));
		}
		ret = vfp_ta_command(t, app, image, enroll ? 48 : sizeof(image), 11, time_ms);
		printf("%s-status=%d\n", enroll ? "enrollment-frame" : "frame-analysis", ret);
		if (ret) {
			report(enroll ? "process enrollment frame" : "analyze captured frame", ret);
			status = 1;
			if (result)
				result->retryable = enroll ? (ret == 1011 || ret == 1047) :
					(ret == 1008 || ret == 1141 || ret == 1011);
		} else if (enroll) {
			uint16_t remaining;
			memcpy(&remaining, image + 40, sizeof(remaining));
			printf("enrollment-samples-remaining=%u\n", remaining);
			if (result) {
				result->remaining = remaining;
				memcpy(&result->finger_id, image + 32, sizeof(result->finger_id));
			}
		} else if (result) {
			memcpy(&result->finger_id, image + 48, sizeof(result->finger_id));
		}
		/* SZAlgo's fixed KPI reply contains processing diagnostics, no image. */
		uint8_t kpi[188] = {};
		vfp_command_header(kpi, 1001, 4);
		ret = vfp_ta_command(t, app, kpi, sizeof(kpi), 12, time_ms);
		if (ret) {
			report("read frame processing diagnostics", ret);
			status = 1;
			if (result)
				result->retryable = false;
		} else {
			for (size_t i = 28; i < sizeof(kpi); i += 4) {
				uint32_t value;
				memcpy(&value, kpi + i, sizeof(value));
				if (value)
					printf("frame-kpi[%zu]=%" PRIu32 "\n", i - 28, value);
			}
		}
	}
out:
	if (illumination_attempted && set_illumination(illumination_fd, false)) {
		report("disable capture illumination", -1);
		status = 1;
		if (result)
			result->retryable = false;
	}
	/* Reset capture state after processing, as observed on the working device. */
	vfp_command_header(prepare, 1002, 11);
	ret = vfp_ta_command(t, app, prepare, sizeof(prepare), 13, time_ms);
	if (ret) {
		report("reset capture state", ret);
		status = 1;
		if (result)
			result->retryable = false;
	}
	/* Sensor::doSleep releases the secure SPI bus before owned TA shutdown. */
	vfp_command_header(sleep, 1002, 8);
	ret = vfp_ta_command(t, app, sleep, sizeof(sleep), 14, time_ms);
	if (ret) {
		report("sleep after capture", ret);
		status = 1;
		if (result)
			result->retryable = false;
	}
	return status;
}

static int test_linux_enrollment(struct vfp_transport *t, uint64_t app, uint64_t time_ms,
			       int illumination_fd, bool persist)
{
	int status = 1;
	bool enrolling = true, authenticating = false;
	if (start_linux_enrollment(t, app, time_ms))
		goto out;
	for (unsigned attempt = 0; attempt < 40 && !interrupted; attempt++) {
		struct frame_result frame;
		if (await_capture_trigger()) {
			report("wait for enrollment sample", -1);
			goto out;
		}
		if (capture_sensor(t, app, time_ms, illumination_fd, ENROLL_IMAGE, &frame)) {
			if (frame.retryable) {
				puts("enrollment-retry=sample-rejected");
				continue;
			}
			goto out;
		}
		if (frame.remaining)
			continue;
		if (persist) {
			status = save_linux_template(t, app, time_ms, frame.finger_id);
			if (!status)
				puts("linux-enrollment-saved; lift your finger before the next test");
			goto out;
		}
		puts("ram-enrollment-completed; keep the same finger in place");
		int ret = finish_linux_enrollment(t, app, time_ms);
		enrolling = false;
		if (ret)
			goto out;
		authenticating = true;
		if (start_linux_session(t, app, time_ms))
			goto out;
		ret = capture_sensor(t, app, time_ms, illumination_fd, ANALYZE_IMAGE, &frame);
		bool matched = !ret && frame.finger_id != 0;
		printf("ram-verification=%s\n", matched ? "matched" : "not-matched");
		status = matched ? 0 : 1;
		goto out;
	}
	fputs("Enrollment test ended before completion\n", stderr);
out:
	if (enrolling && finish_linux_enrollment(t, app, time_ms))
		status = 1;
	if (authenticating && cancel_linux_session(t, app, time_ms))
		status = 1;
	return status;
}

static int test_verification_series(struct vfp_transport *t, uint64_t app, uint64_t time_ms,
                                    int illumination_fd)
{
	unsigned matches = 0;
	for (unsigned attempt = 0; attempt < 5 && !interrupted; attempt++) {
		struct frame_result frame;
		if (await_capture_trigger())
			return report("wait for verification sample", -1);
		int ret = capture_sensor(t, app, time_ms, illumination_fd, ANALYZE_IMAGE, &frame);
		if (ret && !frame.retryable)
			return 1;
		bool matched = !ret && frame.finger_id != 0;
		matches += matched;
		printf("verification-attempt=%u result=%s\n", attempt + 1, matched ? "matched" : "not-matched");
	}
	if (interrupted)
		return 1;
	printf("verification-series-matches=%u attempts=5\n", matches);
	return 0;
}

int main(int argc, char **argv)
{
	struct vfp_transport t = { .fd = -1 };
	bool stored_enrollment = argc == 4 && !strcmp(argv[1], "--enroll-linux-test");
	bool verify_series = argc == 4 && !strcmp(argv[1], "--verify-linux-series");
	bool stored_verification = verify_series || (argc == 4 && !strcmp(argv[1], "--verify-linux-test"));
	bool ram_enrollment = argc == 4 && !strcmp(argv[1], "--test-linux-enrollment");
	bool enrollment_sample = argc == 4 && !strcmp(argv[1], "--sample-linux-enrollment");
	bool session_capture = stored_verification || (argc == 4 && !strcmp(argv[1], "--analyze-linux-session"));
	bool triggered = enrollment_sample || (session_capture && !verify_series) || (argc == 4 && (!strcmp(argv[1], "--analyze-on-trigger") ||
				       !strcmp(argv[1], "--capture-on-trigger")));
	bool analyze = session_capture || (argc == 4 && (!strcmp(argv[1], "--analyze-once") ||
				     !strcmp(argv[1], "--analyze-on-trigger")));
	bool capture_test = stored_enrollment || ram_enrollment || triggered || analyze || (argc == 4 && !strcmp(argv[1], "--capture-once"));
	bool linux_session = argc == 4 && !strcmp(argv[1], "--probe-linux-session");
	bool linux_enrollment = stored_enrollment || ram_enrollment || enrollment_sample || (argc == 4 && !strcmp(argv[1], "--probe-linux-enrollment"));
	bool finish_init = capture_test || linux_session || linux_enrollment || (argc == 4 && !strcmp(argv[1], "--complete-initialization"));
	bool algorithm_init = finish_init || (argc == 4 && !strcmp(argv[1], "--initialize-algorithm"));
	bool sensor_init = algorithm_init || (argc == 4 && !strcmp(argv[1], "--initialize-sensor"));
	bool sensor_test = sensor_init || (argc == 4 && !strcmp(argv[1], "--probe-sensor"));
	bool may_load = sensor_test || (argc == 4 && !strcmp(argv[1], "--load-and-read-version"));
	bool owned_app = false, session_attempted = false, enrollment_attempted = false;
	uint64_t env = UINT64_MAX, loader = UINT64_MAX, app = UINT64_MAX;
	const char *device;
	uint32_t uid = COMPAT_APPLOADER_UID, arch = 0;
	uint8_t creds[32];
	struct sensor_configuration configuration;
	struct timespec now;
	int ret, status = 1, sensor_fd = -1, illumination_fd = -1;

	if (!may_load && (argc != 3 || (strcmp(argv[1], "--inspect") && strcmp(argv[1], "--read-version")))) {
		fprintf(stderr, "Usage: %s --inspect|--read-version /dev/tee0|/dev/smcinvoke\n"
			"       %s --load-and-read-version|--probe-sensor|--initialize-sensor|--initialize-algorithm|--complete-initialization|--probe-linux-session|--probe-linux-enrollment|--capture-once|--analyze-once|--capture-on-trigger|--analyze-on-trigger|--analyze-linux-session|--sample-linux-enrollment|--test-linux-enrollment|--enroll-linux-test|--verify-linux-test|--verify-linux-series /dev/tee0 firmware.elf\n", argv[0], argv[0]);
		return 2;
	}
	if (linux_enrollment && getuid() != 0) {
		fprintf(stderr, "Linux enrollment tests require root\n");
		return 1;
	}
	device = argv[2];
	if (strcmp(device, "/dev/tee0") && strcmp(device, "/dev/smcinvoke")) {
		fprintf(stderr, "Unsupported transport path\n");
		return 2;
	}
	t.android = !strcmp(device, "/dev/smcinvoke");
	if (may_load && t.android) {
		fprintf(stderr, "Loading and sensor tests require native Linux QTEE\n");
		return 2;
	}
	if (sensor_test) {
		struct sigaction action = { .sa_handler = stop_capture };
		sigemptyset(&action.sa_mask);
		if (sigaction(SIGINT, &action, NULL) || sigaction(SIGTERM, &action, NULL))
			return report("capture signal handlers", -1);
	}
	if (capture_test) {
		char state[3];
		illumination_fd = open(N11_ILLUMINATION, O_RDWR | O_CLOEXEC);
		if (illumination_fd < 0)
			return report("open panel illumination", -1);
		ssize_t length = read(illumination_fd, state, sizeof(state));
		if (length != 2 || memcmp(state, "0\n", 2)) {
			fprintf(stderr, "Panel illumination must be idle before capture\n");
			close(illumination_fd);
			return 1;
		}
	}
	t.fd = open(device, O_RDWR | O_CLOEXEC);
	if (t.fd < 0) {
		report("open transport", -1);
		goto out;
	}
	if (!t.android) {
		struct tee_ioctl_version_data version = {};
		ret = ioctl(t.fd, TEE_IOC_VERSION, &version);
		if (ret < 0) { report("TEE_IOC_VERSION", -1); goto out; }
		if (version.impl_id != TEE_IMPL_ID_QTEE ||
		    !(version.gen_caps & TEE_GEN_CAP_OBJREF)) {
			fprintf(stderr, "Device is not a QTEE object transport\n");
			goto out;
		}
	}
	if (clock_gettime(CLOCK_REALTIME, &now)) {
		report("clock_gettime", -1);
		goto out;
	}
	size_t len = vfp_tee_credentials(creds, getuid(),
				(uint64_t)now.tv_sec * 1000 + now.tv_nsec / 1000000);
	struct vfp_parameter registration[] = {
		{ .type = BUFFER_IN, .buffer = creds, .size = len },
		{ .type = OBJECT_OUT },
	};
	/* IClientEnv::registerLegacy, the vendor's documented CBOR fallback. */
	ret = vfp_tee_invoke(&t, t.android ? (uint64_t)t.fd : UINT64_MAX, 1,
		     registration, 2);
	if (ret) { report("register client", ret); goto out; }
	env = registration[1].object;
	struct vfp_parameter service[] = {
		{ .type = BUFFER_IN, .buffer = &uid, .size = sizeof(uid) },
		{ .type = OBJECT_OUT },
	};
	ret = vfp_tee_invoke(&t, env, 0, service, 2);
	if (ret) { report("open compatibility loader", ret); goto out; }
	loader = service[1].object;
	char name[] = "gfvermeer";
	struct vfp_parameter connection[] = {
		{ .type = BUFFER_IN, .buffer = name, .size = sizeof(name) - 1 },
		{ .type = BUFFER_OUT, .buffer = &arch, .size = sizeof(arch) },
		{ .type = OBJECT_OUT },
	};
	/* Inspection connects only; loading requires an explicit command-line mode. */
	ret = vfp_tee_invoke(&t, loader, 2, connection, 3);
	if (ret == 23 && may_load) {
		ret = vfp_ta_load(&t, loader, argv[3], &app);
		if (ret) { report("load signed gfvermeer", ret); goto out; }
		owned_app = true;
		arch = 2;
	} else if (ret) {
		report("connect gfvermeer", ret);
		goto out;
	} else {
		app = connection[2].object;
	}
	if (sensor_test && !owned_app) {
		fprintf(stderr, "Sensor test requires its own TA; another client already loaded it\n");
		goto out;
	}
	if ((!owned_app && connection[1].size != sizeof(arch)) || app == UINT64_MAX) {
		fprintf(stderr, "Malformed compatibility loader response\n");
		goto out;
	}
	if (interrupted)
		goto out;
	printf("transport=%s service=%u app=gfvermeer architecture=%u connected\n",
	       t.android ? "smcinvoke" : "qcomtee", uid, arch);
	uint64_t time_ms = (uint64_t)now.tv_sec * 1000 + now.tv_nsec / 1000000;
	if (sensor_test) {
		sensor_fd = open("/dev/goodix_fp", O_RDWR | O_CLOEXEC | O_NONBLOCK);
		if (sensor_fd < 0) { report("open sensor resources", -1); goto out; }
		if (ioctl(sensor_fd, GOODIX_FP_IOC_RESET, 0) < 0 ||
		    ioctl(sensor_fd, GOODIX_FP_IOC_ENABLE_IRQ, 0) < 0) {
			report("reset/enable sensor IRQ", -1);
			goto out;
		}
		status = probe_sensor(&t, app, time_ms);
		if (!status && sensor_init)
			status = initialize_sensor(&t, app, time_ms, &configuration);
		if (!status && finish_init)
			status = configure_sensor(&t, app, time_ms, &configuration, linux_enrollment);
		if (!status && algorithm_init)
			status = initialize_algorithm(&t, app, time_ms);
		if (!status && finish_init)
			status = finish_initialization(&t, app, time_ms);
		if (!status && linux_session)
			status = probe_linux_session(&t, app, time_ms);
		if (!status && linux_enrollment && !enrollment_sample && !ram_enrollment && !stored_enrollment)
			status = probe_linux_enrollment(&t, app, time_ms);
		if (!status && enrollment_sample) {
			enrollment_attempted = true;
			status = start_linux_enrollment(&t, app, time_ms);
		}
		if (!status && session_capture) {
			session_attempted = true;
			status = start_linux_session(&t, app, time_ms);
		}
		/* Initialize with an unobstructed sensor before asking for a finger. */
		if (!status && triggered && !ram_enrollment && await_capture_trigger())
			status = report("wait for capture trigger", -1);
		if (!status && (ram_enrollment || stored_enrollment))
			status = test_linux_enrollment(&t, app, time_ms, illumination_fd, stored_enrollment);
		else if (!status && verify_series)
			status = test_verification_series(&t, app, time_ms, illumination_fd);
		else if (!status && capture_test) {
			struct frame_result frame;
			status = capture_sensor(&t, app, time_ms, illumination_fd,
					 enrollment_sample ? ENROLL_IMAGE : analyze ? ANALYZE_IMAGE : CAPTURE_IMAGE, &frame);
			if (stored_verification) {
				bool matched = !status && frame.finger_id != 0;
				printf("linux-verification=%s\n", matched ? "matched" : "not-matched");
				status = matched ? 0 : 1;
			}
		}
	} else {
		status = may_load || !strcmp(argv[1], "--read-version") ?
			read_version(&t, app, time_ms) : 0;
	}
	if (interrupted)
		status = 1;
out:
	if (enrollment_attempted && finish_linux_enrollment(&t, app, time_ms))
		status = 1;
	if (session_attempted && cancel_linux_session(&t, app, time_ms))
		status = 1;
	/* QSEECom_shutdown_app() calls op 2 on a controller it loaded itself. */
	if (owned_app) {
		ret = vfp_tee_invoke(&t, app, 2, NULL, 0);
		if (ret) { report("shutdown owned gfvermeer", ret); status = 1; }
	}
	vfp_tee_release(&t, app);
	vfp_tee_release(&t, loader);
	vfp_tee_release(&t, env);
	if (t.fd >= 0)
		close(t.fd);
	if (sensor_fd >= 0)
		close(sensor_fd);
	if (illumination_fd >= 0)
		close(illumination_fd);
	return status;
}
