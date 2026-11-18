// SPDX-License-Identifier: BSD-3-Clause
/*
 * Copyright (c) 2018, Linaro Ltd.
 */
#include <arpa/inet.h>
#include <sys/select.h>
#include <sys/stat.h>
#include <errno.h>
#include <fcntl.h>
#include <libgen.h>
#include <libqrtr.h>
#include <limits.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include "list.h"
#include "translate.h"

#define MAX(x, y) ((x) > (y) ? (x) : (y))

/* RFC 2348: TFTP Blocksize Option - valid range 8 to 65464 bytes */
#define MIN_BLKSIZE 8
#define MAX_BLKSIZE 65464

/* RFC 7440 allows up to 65535. The modem asks for 10 blocks of 7680 bytes */
#define MIN_WSIZE 1
#define MAX_WSIZE 256
#define MAX_WINDOW_BYTES (1024 * 1024)

/*
 * A boot opens about ten transfers from the modem, seven of them at once.
 * The second limit keeps one remote processor from taking every transfer.
 */
#define MAX_SESSIONS 64
#define MAX_NODE_SESSIONS 32

/* The modem retries within seconds, so a transfer this quiet is dead */
#define SESSION_IDLE_MS (120 * 1000)
#define REAP_INTERVAL_SEC 10

/* Reasonable limits for custom options */
#define MAX_RSIZE (100 * 1024 * 1024)  /* 100 MB */
#define MIN_TIMEOUTMS 1
#define MAX_TIMEOUTMS 255000  /* 255 seconds */
#define MIN_SEEK 0

enum {
	OP_RRQ = 1,
	OP_WRQ,
	OP_DATA,
	OP_ACK,
	OP_ERROR,
	OP_OACK,
};

/* RFC 1350: TFTP Error Codes */
enum tftp_error {
	TFTP_ERROR_UNDEF = 0,		/* Not defined, see error message */
	TFTP_ERROR_ENOENT = 1,		/* File not found */
	TFTP_ERROR_EACCESS = 2,		/* Access violation */
	TFTP_ERROR_ENOSPACE = 3,	/* Disk full or allocation exceeded */
	TFTP_ERROR_EBADOP = 4,		/* Illegal TFTP operation */
	TFTP_ERROR_EBADID = 5,		/* Unknown transfer ID */
	TFTP_ERROR_EEXISTS = 6,		/* File already exists */
	TFTP_ERROR_ENOUSER = 7,		/* No such user */
	TFTP_ERROR_EOPTNEG = 8,		/* Option negotiation failed (RFC 2347) */
	ERROR_END_OF_TRANSFER = 9,	/* Custom: End of transfer (not an error) */
};

struct tftp_client {
	struct list_head node;

	struct sockaddr_qrtr sq;

	int sock;
	int fd;

	size_t block;

	size_t blksize;
	size_t rsize;
	size_t wsize;
	unsigned int timeoutms;
	off_t seek;

	uint8_t *blk_buf;
	uint8_t *rw_buf;
	size_t rw_buf_size;
	size_t blk_offset;
	uint16_t blk_expected;

	long long last_active_ms;

	/* A writer's file below /readwrite/ (translate_rw_name()), or NULL */
	char *rw_name;
};

static bool tftp_debug;

static struct list_head readers = LIST_INIT(readers);
static struct list_head writers = LIST_INIT(writers);

static long long now_ms(void)
{
	struct timespec ts;

	/* Not CLOCK_BOOTTIME: a suspended phone must not age a transfer */
	clock_gettime(CLOCK_MONOTONIC, &ts);
	return ts.tv_sec * 1000LL + ts.tv_nsec / 1000000;
}

/* True if @sq may open another transfer. */
static bool session_slot_free(const struct sockaddr_qrtr *sq)
{
	struct tftp_client *client;
	int total = 0;
	int node = 0;

	list_for_each_entry(client, &readers, node) {
		total++;
		node += client->sq.sq_node == sq->sq_node;
	}
	list_for_each_entry(client, &writers, node) {
		total++;
		node += client->sq.sq_node == sq->sq_node;
	}
	return total < MAX_SESSIONS && node < MAX_NODE_SESSIONS;
}

static void log_debug(const char *fmt, ...)
{
	va_list ap;

	if (!tftp_debug)
		return;

	va_start(ap, fmt);
	vfprintf(stderr, fmt, ap);
	va_end(ap);
	fflush(stderr);
}

static void log_err(const char *fmt, ...)
{
	va_list ap;

	va_start(ap, fmt);
	vfprintf(stderr, fmt, ap);
	va_end(ap);
	fflush(stderr);
}

static void log_info(const char *fmt, ...)
{
	va_list ap;

	va_start(ap, fmt);
	vfprintf(stdout, fmt, ap);
	va_end(ap);
	fflush(stderr);
}

static int tftp_send_error(int sock, enum tftp_error code, const char *msg)
{
	size_t len;
	char *buf;
	int rc;

	len = 4 + strlen(msg) + 1;

	buf = calloc(1, len);
	if (!buf)
		return -1;

	*(uint16_t *)buf = htons(OP_ERROR);
	*(uint16_t *)(buf + 2) = htons(code);
	memcpy(buf + 4, msg, len - 4);

	rc = send(sock, buf, len, 0);
	free(buf);
	return rc;
}

/**
 * tftp_send_error_to() - send TFTP ERROR packet to a remote address
 * @sq: remote address to send error to
 * @code: TFTP error code
 * @msg: error message string
 *
 * Creates a temporary socket, connects to the remote address, sends an
 * ERROR packet, and closes the socket. This is used when we need to send
 * an error before establishing a client session.
 */
static void tftp_send_error_to(struct sockaddr_qrtr *sq, enum tftp_error code, const char *msg)
{
	int sock;
	int ret;

	sock = qrtr_open(0);
	if (sock < 0)
		return;

	ret = connect(sock, (struct sockaddr *)sq, sizeof(*sq));
	if (ret >= 0)
		tftp_send_error(sock, code, msg);

	close(sock);
}

static ssize_t tftp_send_data(struct tftp_client *client,
			      unsigned int block, size_t offset, size_t response_size)
{
	ssize_t len;
	size_t send_len;
	uint8_t *buf = client->blk_buf;
	uint8_t *p = buf;

	*p++ = 0;
	*p++ = OP_DATA;

	*p++ = (block >> 8) & 0xff;
	*p++ = block & 0xff;

	len = pread(client->fd, p, client->blksize, offset);
	if (len < 0) {
		log_err("failed to read data: %s\n", strerror(errno));
		tftp_send_error(client->sock, TFTP_ERROR_UNDEF, "Read error");
		return len;
	}

	p += len;

	/* If rsize was set, we should limit the data in the response to n bytes */
	if (response_size != 0) {
		/* Header (4 bytes) + data size */
		send_len = 4 + response_size;
		if (send_len > p - buf) {
			log_err("requested data of %ld bytes but only read %ld bytes from file, rejecting\n",
				response_size, len);
			return -EINVAL;
		}
	} else {
		send_len = p - buf;
	}

	log_debug("Sending %zd bytes of DATA to %d:%d\n", send_len, client->sq.sq_node, client->sq.sq_port);
	return send(client->sock, buf, send_len, 0);
}


static int tftp_send_ack(int sock, int block)
{
	struct {
		uint16_t opcode;
		uint16_t block;
	} ack = { htons(OP_ACK), htons(block) };

	return send(sock, &ack, sizeof(ack), 0);
}

static int tftp_send_oack(int sock, size_t *blocksize, size_t *tsize,
			  size_t *wsize, unsigned int *timeoutms, size_t *rsize,
			  off_t *seek, bool ack_unlink)
{
	char buf[512];
	char *end = buf + sizeof(buf);
	char *p = buf;
	int n;

	*p++ = 0;
	*p++ = OP_OACK;

	if (blocksize) {
		if (p + 8 >= end)
			return -1;
		memcpy(p, "blksize", 8);
		p += 8;

		n = snprintf(p, end - p, "%zd", *blocksize);
		if (n < 0 || n >= end - p)
			return -1;
		p += n;
		*p++ = '\0';
	}

	if (timeoutms) {
		if (p + 10 >= end)
			return -1;
		memcpy(p, "timeoutms", 10);
		p += 10;

		n = snprintf(p, end - p, "%d", *timeoutms);
		if (n < 0 || n >= end - p)
			return -1;
		p += n;
		*p++ = '\0';
	}

	if (tsize && *tsize != -1) {
		if (p + 6 >= end)
			return -1;
		memcpy(p, "tsize", 6);
		p += 6;

		n = snprintf(p, end - p, "%zd", *tsize);
		if (n < 0 || n >= end - p)
			return -1;
		p += n;
		*p++ = '\0';
	}

	if (wsize) {
		if (p + 6 >= end)
			return -1;
		memcpy(p, "wsize", 6);
		p += 6;

		n = snprintf(p, end - p, "%zd", *wsize);
		if (n < 0 || n >= end - p)
			return -1;
		p += n;
		*p++ = '\0';
	}

	if (rsize) {
		if (p + 6 >= end)
			return -1;
		memcpy(p, "rsize", 6);
		p += 6;

		n = snprintf(p, end - p, "%zd", *rsize);
		if (n < 0 || n >= end - p)
			return -1;
		p += n;
		*p++ = '\0';
	}

	if (seek) {
		if (p + 5 >= end)
			return -1;
		memcpy(p, "seek", 5);
		p += 5;

		n = snprintf(p, end - p, "%zd", (size_t)*seek);
		if (n < 0 || n >= end - p)
			return -1;
		p += n;
		*p++ = '\0';
	}

	if (ack_unlink) {
		if (p + 9 >= end)
			return -1;
		memcpy(p, "unlink\0" "0", 9);
		p += 9;
	}

	return send(sock, buf, p - buf, 0);
}

static int parse_options(const char *buf, size_t len, size_t *blksize,
			 ssize_t *tsize, size_t *wsize, unsigned int *timeoutms,
			 size_t *rsize, off_t *seek, bool *do_unlink)
{
	const char *opt, *value;
	long long parsed_val;
	const char *end = buf + len;
	const char *p = buf;
	size_t value_len;
	size_t opt_len;
	char *endptr;

	while (p < end) {
		/* Ensure option string is null-terminated within buffer */
		opt = p;
		opt_len = strnlen(opt, end - p);
		if (opt_len == (size_t)(end - p)) {
			log_err("Malformed options: option not null-terminated\n");
			return -1;
		}
		p += opt_len + 1;

		/* Ensure we have space for value string */
		if (p >= end) {
			log_err("Malformed options: missing value\n");
			return -1;
		}

		/* Ensure value string is null-terminated within buffer */
		value = p;
		value_len = strnlen(value, end - p);
		if (value_len == (size_t)(end - p)) {
			log_err("Malformed options: value not null-terminated\n");
			return -1;
		}
		p += value_len + 1;

		/*
		 * blksize: block size - how many bytes to send at once
		 * timeoutms: timeout in milliseconds
		 * tsize: total size - request to get file size in bytes
		 * rsize: read size - how many bytes to send, not full file
		 * wsize: window size - how many blocks to send without ACK
		 * seek: offset from beginning of file in bytes to start reading
		 */
		if (!strcmp(opt, "blksize")) {
			errno = 0;
			parsed_val = strtoll(value, &endptr, 10);
			if (errno != 0 || *endptr != '\0' || parsed_val < MIN_BLKSIZE || parsed_val > MAX_BLKSIZE) {
				log_err("Invalid blksize value '%s' (must be %d-%d)\n",
					value, MIN_BLKSIZE, MAX_BLKSIZE);
				return -1;
			}
			*blksize = (size_t)parsed_val;
		} else if (!strcmp(opt, "timeoutms")) {
			errno = 0;
			parsed_val = strtoll(value, &endptr, 10);
			if (errno != 0 || *endptr != '\0' || parsed_val < MIN_TIMEOUTMS || parsed_val > MAX_TIMEOUTMS) {
				log_err("Invalid timeoutms value '%s' (must be %d-%d)\n",
					value, MIN_TIMEOUTMS, MAX_TIMEOUTMS);
				return -1;
			}
			*timeoutms = (unsigned int)parsed_val;
		} else if (!strcmp(opt, "tsize")) {
			errno = 0;
			parsed_val = strtoll(value, &endptr, 10);
			/* ssize_t has 32 bits on 32-bit builds */
			if (errno != 0 || *endptr != '\0' || parsed_val < 0 ||
			    (ssize_t)parsed_val != parsed_val) {
				log_err("Invalid tsize value '%s'\n", value);
				return -1;
			}
			*tsize = (ssize_t)parsed_val;
		} else if (!strcmp(opt, "rsize")) {
			errno = 0;
			parsed_val = strtoll(value, &endptr, 10);
			if (errno != 0 || *endptr != '\0' || parsed_val < 1 || parsed_val > MAX_RSIZE) {
				log_err("Invalid rsize value '%s' (must be 1-%d)\n",
					value, MAX_RSIZE);
				return -1;
			}
			*rsize = (size_t)parsed_val;
		} else if (!strcmp(opt, "wsize")) {
			errno = 0;
			parsed_val = strtoll(value, &endptr, 10);
			if (errno != 0 || *endptr != '\0' || parsed_val < MIN_WSIZE || parsed_val > MAX_WSIZE) {
				log_err("Invalid wsize value '%s' (must be %d-%d)\n",
					value, MIN_WSIZE, MAX_WSIZE);
				return -1;
			}
			*wsize = (size_t)parsed_val;
		} else if (!strcmp(opt, "seek")) {
			errno = 0;
			parsed_val = strtoll(value, &endptr, 10);
			/* off_t has 32 bits on 32-bit builds */
			if (errno != 0 || *endptr != '\0' || parsed_val < MIN_SEEK ||
			    (off_t)parsed_val != parsed_val) {
				log_err("Invalid seek value '%s' (must be >= %d)\n",
					value, MIN_SEEK);
				return -1;
			}
			*seek = (off_t)parsed_val;
		} else if (!strcmp(opt, "unlink")) {
			/*
			 * Delete the file instead of writing it. Like
			 * Qualcomm's server, the value is not used.
			 */
			if (!do_unlink) {
				log_err("Unlink option used in an RRQ\n");
				return -1;
			}
			*do_unlink = true;
		} else {
			log_err("Ignoring unknown option '%s' with value '%s'\n", opt, value);
		}
	}

	return 0;
}

static void handle_rrq(const char *buf, size_t len, struct sockaddr_qrtr *sq)
{
	struct tftp_client *client;
	const char *filename;
	const char *mode;
	const char *p;
	const char *end = buf + len;
	size_t filename_len, mode_len;
	ssize_t tsize = -1;
	size_t blksize = 512;
	unsigned int timeoutms = 1000;
	size_t rsize = 0;
	size_t wsize = 1;
	off_t seek = -1;
	bool do_oack = false;
	char clean_filename[PATH_MAX];
	int sock;
	int ret;
	int fd;

	p = buf + 2;

	/* Parse filename - ensure it's NUL-terminated within buffer */
	filename = p;
	filename_len = strnlen(filename, end - p);
	if (filename_len == (size_t)(end - p)) {
		log_err("RRQ: filename not NUL-terminated\n");
		return;
	}
	p += filename_len + 1;

	/* Parse mode - ensure it's NUL-terminated within buffer */
	if (p >= end) {
		log_err("RRQ: truncated packet, missing mode\n");
		return;
	}
	mode = p;
	mode_len = strnlen(mode, end - p);
	if (mode_len == (size_t)(end - p)) {
		log_err("RRQ: mode not NUL-terminated\n");
		return;
	}
	p += mode_len + 1;

	if (strcasecmp(mode, "octet")) {
		log_err("RRQ: unsupported mode '%s', rejecting\n", mode);
		tftp_send_error_to(sq, TFTP_ERROR_EBADOP, "Only octet mode supported");
		return;
	}

	/* Normalize (collapse repeated slashes) and validate the filename */
	if (normalize_and_sanitize_path(filename, clean_filename,
					sizeof(clean_filename)) < 0) {
		log_err("read with invalid filename requested from %d:%d: %s\n",
			sq->sq_node, sq->sq_port, filename);
		tftp_send_error_to(sq, TFTP_ERROR_EACCESS, "Access violation");
		return;
	}
	filename = clean_filename;

	if (p < buf + len) {
		do_oack = true;
		ret = parse_options(p, len - (p - buf), &blksize, &tsize, &wsize,
				    &timeoutms, &rsize, &seek, NULL);
		if (ret < 0) {
			log_err("Invalid options in RRQ, rejecting\n");
			tftp_send_error_to(sq, TFTP_ERROR_EOPTNEG, "Option negotiation failed");
			return;
		}
	}

	log_debug("read request for %s (mode: %s, rsize: %d, seek: %d) from %d:%d\n",
		  filename, mode, rsize, seek, sq->sq_node, sq->sq_port);

	if (!session_slot_free(sq)) {
		log_err("too many transfers, refusing a read from %d:%d\n", sq->sq_node, sq->sq_port);
		tftp_send_error_to(sq, TFTP_ERROR_UNDEF, "Too many transfers");
		return;
	}

	sock = qrtr_open(0);
	if (sock < 0) {
		log_err("unable to create new qrtr socket, reject\n");
		return;
	}

	ret = connect(sock, (struct sockaddr *)sq, sizeof(*sq));
	if (ret < 0) {
		log_err("unable to connect new qrtr socket to remote\n");
		goto out_close_sock;
		return;
	}

	fd = translate_open(filename, O_RDONLY);
	if (fd < 0) {
		log_err("unable to open %s (%d), reject\n", filename, errno);
		tftp_send_error(sock, TFTP_ERROR_ENOENT, "file not found");
		goto out_close_sock;
		return;
	}

	if (tsize != -1) {
		tsize = lseek(fd, 0, SEEK_END);
		if (tsize < 0) {
			log_err("unable to determine file size for %s: %s\n",
				filename, strerror(errno));
			tftp_send_error(sock, TFTP_ERROR_UNDEF, "Cannot determine file size");
			goto out_close_fd;
		}
		/* Reset file position to beginning */
		lseek(fd, 0, SEEK_SET);
	}

	client = calloc(1, sizeof(*client));
	if (!client) {
		log_err("Memory allocation failure\n");
		tftp_send_error(sock, TFTP_ERROR_UNDEF, "Resources temporarily unavailable");
		/* client is NULL; free(NULL) is a no-op, fd and sock get closed */
		goto out_free_client;
	}
	client->sq = *sq;
	client->sock = sock;
	client->fd = fd;
	client->blksize = blksize;
	client->rsize = rsize;
	client->wsize = wsize;
	client->timeoutms = timeoutms;
	client->seek = seek < 0 ? 0 : seek;
	client->last_active_ms = now_ms();

	client->blk_buf = calloc(1, blksize + 4);
	if (!client->blk_buf) {
		log_err("Memory allocation failure\n");
		tftp_send_error(sock, TFTP_ERROR_UNDEF, "Resources temporarily unavailable");
		goto out_free_client;
		return;
	}

	log_info("%s opened for reading from %d:%d\n", filename, sq->sq_node, sq->sq_port);

	list_add(&readers, &client->node);

	if (do_oack) {
		tftp_send_oack(client->sock, &blksize,
			       (size_t *)&tsize,
			       wsize ? &wsize : NULL,
			       &client->timeoutms,
			       rsize ? &rsize : NULL,
			       seek >= 0 ? &seek : NULL, false);
	} else {
		tftp_send_data(client, 1, 0, 0);
	}

	return;

out_free_client:
	free(client);
out_close_fd:
	close(fd);
out_close_sock:
	close(sock);
}

/* Whether a transfer is writing the read-write file @name */
static bool rw_name_written(const char *name)
{
	struct tftp_client *client;

	list_for_each_entry(client, &writers, node) {
		if (client->rw_name && !strcmp(client->rw_name, name))
			return true;
	}
	return false;
}

/**
 * handle_unlink() - delete a file on request of the client
 * @filename: path requested in the WRQ
 * @sq: remote address of the client
 * @blksize: negotiated block size, echoed in the OACK
 * @timeoutms: negotiated timeout, echoed in the OACK
 *
 * The modem asks for a read-write file to be deleted with a WRQ that
 * carries the "unlink" option. Success is acknowledged with an OACK that
 * echoes the option, and nothing is transferred.
 */
static void handle_unlink(const char *filename, struct sockaddr_qrtr *sq,
			  size_t blksize, unsigned int timeoutms)
{
	char name[PATH_MAX];
	int sock;
	int ret;
	int err;

	/*
	 * A writer would go on writing the deleted file outside the readwrite
	 * budget. The modem deletes only files it has finished with.
	 */
	if (translate_rw_name(filename, name) == 0 && name[0] && rw_name_written(name)) {
		log_err("unlink of %s refused, a transfer is writing it\n", filename);
		tftp_send_error_to(sq, TFTP_ERROR_EACCESS, "File in use");
		return;
	}

	if (translate_unlink(filename) < 0) {
		err = errno;
		log_err("unable to unlink %s (%d)\n", filename, err);
		if (err == ENOENT)
			tftp_send_error_to(sq, TFTP_ERROR_ENOENT, "file not found");
		else
			tftp_send_error_to(sq, TFTP_ERROR_EACCESS, "Access violation");
		return;
	}

	log_info("%s unlinked by %d:%d\n", filename, sq->sq_node, sq->sq_port);

	sock = qrtr_open(0);
	if (sock < 0) {
		log_err("unable to create new qrtr socket, reject\n");
		return;
	}

	ret = connect(sock, (struct sockaddr *)sq, sizeof(*sq));
	if (ret < 0)
		log_err("unable to connect new qrtr socket to remote\n");
	else
		tftp_send_oack(sock, &blksize, NULL, NULL, &timeoutms, NULL, NULL, true);

	close(sock);
}

static void handle_wrq(const char *buf, size_t len, struct sockaddr_qrtr *sq)
{
	struct tftp_client *client;
	char rw_name[PATH_MAX];
	size_t name_size;
	const char *filename;
	const char *mode;
	const char *p;
	const char *end = buf + len;
	size_t filename_len, mode_len;
	ssize_t tsize = -1;
	size_t blksize = 512;
	unsigned int timeoutms = 1000;
	size_t rsize = 0;
	size_t wsize = 1;
	off_t seek = -1;
	bool do_oack = false;
	bool do_unlink = false;
	char clean_filename[PATH_MAX];
	int sock;
	int ret;
	int fd;

	p = buf + 2;

	/* Parse filename - ensure it's NUL-terminated within buffer */
	filename = p;
	filename_len = strnlen(filename, end - p);
	if (filename_len == (size_t)(end - p)) {
		log_err("WRQ: filename not NUL-terminated\n");
		return;
	}
	p += filename_len + 1;

	/* Parse mode - ensure it's NUL-terminated within buffer */
	if (p >= end) {
		log_err("WRQ: truncated packet, missing mode\n");
		return;
	}
	mode = p;
	mode_len = strnlen(mode, end - p);
	if (mode_len == (size_t)(end - p)) {
		log_err("WRQ: mode not NUL-terminated\n");
		return;
	}
	p += mode_len + 1;

	if (strcasecmp(mode, "octet")) {
		log_err("WRQ: unsupported mode '%s', rejecting\n", mode);
		tftp_send_error_to(sq, TFTP_ERROR_EBADOP, "Only octet mode supported");
		return;
	}

	log_debug("write request for %s (%s) from %d:%d\n", filename, mode, sq->sq_node, sq->sq_port);

	/* Normalize (collapse repeated slashes) and validate the filename */
	if (normalize_and_sanitize_path(filename, clean_filename,
					sizeof(clean_filename)) < 0) {
		log_err("write with invalid filename requested from %d:%d: %s\n",
			sq->sq_node, sq->sq_port, filename);
		tftp_send_error_to(sq, TFTP_ERROR_EACCESS, "Access violation");
		return;
	}
	filename = clean_filename;

	if (p < buf + len) {
		do_oack = true;
		ret = parse_options(p, len - (p - buf), &blksize, &tsize, &wsize,
				    &timeoutms, &rsize, &seek, &do_unlink);
		if (ret < 0) {
			log_err("Invalid options in WRQ, rejecting\n");
			tftp_send_error_to(sq, TFTP_ERROR_EOPTNEG, "Option negotiation failed");
			return;
		}
	}

	if (do_unlink) {
		handle_unlink(filename, sq, blksize, timeoutms);
		return;
	}

	if (translate_rw_name(filename, rw_name) < 0) {
		log_err("write with too long a name requested from %d:%d\n",
			sq->sq_node, sq->sq_port);
		tftp_send_error_to(sq, TFTP_ERROR_EACCESS, "Access violation");
		return;
	}

	if (blksize * wsize > MAX_WINDOW_BYTES) {
		log_err("window of %zu blocks of %zu bytes refused\n", wsize, blksize);
		tftp_send_error_to(sq, TFTP_ERROR_EOPTNEG, "Option negotiation failed");
		return;
	}

	if (seek > TQFTPSERV_MAX_FILE_BYTES) {
		log_err("write at offset %lld refused\n", (long long)seek);
		tftp_send_error_to(sq, TFTP_ERROR_ENOSPACE, "File too large");
		return;
	}

	if (!session_slot_free(sq)) {
		log_err("too many transfers, refusing a write from %d:%d\n", sq->sq_node, sq->sq_port);
		tftp_send_error_to(sq, TFTP_ERROR_UNDEF, "Too many transfers");
		return;
	}

	fd = translate_open(filename, O_WRONLY | O_CREAT);
	if (fd < 0) {
		log_debug("unable to open %s (%d), reject\n", filename, errno);
		if (errno == ENOSPC)
			tftp_send_error_to(sq, TFTP_ERROR_ENOSPACE, "Too many files");
		else
			tftp_send_error_to(sq, TFTP_ERROR_EACCESS, "Access violation");
		return;
	}

	if (seek > 0 && lseek(fd, seek, SEEK_SET) < 0) {
		log_err("unable to seek in %s (%d), reject\n", filename, errno);
		tftp_send_error_to(sq, TFTP_ERROR_UNDEF, "Seek failed");
		close(fd);
		return;
	}

	sock = qrtr_open(0);
	if (sock < 0) {
		log_err("unable to create new qrtr socket, reject\n");
		goto out_close_fd;
		return;
	}

	ret = connect(sock, (struct sockaddr *)sq, sizeof(*sq));
	if (ret < 0) {
		log_err("unable to connect new qrtr socket to remote\n");
		goto out_close_sock;
		return;
	}

	client = calloc(1, sizeof(*client));
	if (!client) {
		log_err("Memory allocation failure\n");
		tftp_send_error(sock, TFTP_ERROR_UNDEF, "Resources temporary unavailable");
		/* client is NULL; free(NULL) is a no-op, fd and sock get closed */
		goto out_free_client;
	}
	client->sq = *sq;
	client->sock = sock;
	client->fd = fd;
	client->blksize = blksize;
	client->rsize = rsize;
	client->wsize = wsize;
	client->timeoutms = timeoutms;
	client->seek = seek < 0 ? 0 : seek;
	client->rw_buf_size = blksize * wsize;
	client->blk_expected = 1;
	client->last_active_ms = now_ms();

	client->blk_buf = calloc(1, blksize + 4);
	if (!client->blk_buf) {
		log_err("Memory allocation failure\n");
		tftp_send_error(sock, TFTP_ERROR_UNDEF, "Resources temporary unavailable");
		goto out_free_client;
		return;
	}

	client->rw_buf = calloc(1, client->rw_buf_size);
	if (!client->rw_buf) {
		log_err("Memory allocation failure\n");
		tftp_send_error(sock, TFTP_ERROR_UNDEF, "Resources temporary unavailable");
		goto out_free_blk_buf;
		return;
	}

	if (rw_name[0]) {
		name_size = strlen(rw_name) + 1;
		client->rw_name = calloc(1, name_size);
		if (!client->rw_name) {
			log_err("Memory allocation failure\n");
			tftp_send_error(sock, TFTP_ERROR_UNDEF, "Resources temporary unavailable");
			goto out_free_rw_buf;
		}
		memcpy(client->rw_name, rw_name, name_size);
	}

	/*
	 * Without "seek" the request writes the whole file, so what was there
	 * before is dropped, as Qualcomm's server does. With "seek" the client
	 * rewrites the file from that offset and the rest is kept. Drop it only
	 * once the request is accepted: a rejected request changes nothing.
	 */
	if (seek < 0 && ftruncate(fd, 0) < 0) {
		log_err("unable to truncate %s (%d), reject\n", filename, errno);
		tftp_send_error(sock, TFTP_ERROR_UNDEF, "Truncate failed");
		goto out_free_rw_name;
	}

	log_info("%s opened for writing from %d:%d\n", filename, sq->sq_node, sq->sq_port);

	list_add(&writers, &client->node);

	if (do_oack) {
		tftp_send_oack(client->sock, &blksize,
			       (size_t *)&tsize,
			       wsize ? &wsize : NULL,
			       &client->timeoutms,
			       rsize ? &rsize : NULL,
			       seek >= 0 ? &seek : NULL, false);
	} else {
		/* Without options the first DATA block follows an ACK of block 0 */
		tftp_send_ack(client->sock, 0);
	}

	return;

out_free_rw_name:
	free(client->rw_name);
out_free_rw_buf:
	free(client->rw_buf);
out_free_blk_buf:
	free(client->blk_buf);
out_free_client:
	free(client);
out_close_sock:
	close(sock);
out_close_fd:
	close(fd);
}

static int handle_reader(struct tftp_client *client)
{
	struct sockaddr_qrtr sq;
	unsigned int block;
	uint16_t last;
	/* Unsigned: char is signed on some hosts, and block numbers go past 0x7fff */
	uint8_t buf[128];
	socklen_t sl;
	ssize_t len;
	ssize_t n = 0;
	int opcode;
	int ret;

	sl = sizeof(sq);
	/* Reserve one byte so the ERROR message can be NUL-terminated below */
	len = recvfrom(client->sock, buf, sizeof(buf) - 1, 0, (void *)&sq, &sl);
	if (len < 0) {
		ret = -errno;
		if (ret != -ENETRESET)
			log_err("recvfrom failed when handling reader: %d\n", ret);
		return -1;
	}

	/* Drop unsolicited messages, and keep the transfer */
	if (sq.sq_node != client->sq.sq_node ||
	    sq.sq_port != client->sq.sq_port) {
		log_debug("Discarding spoofed message\n");
		return 1;
	}

	client->last_active_ms = now_ms();

	/* Need at least opcode and block/error fields */
	if (len < 4) {
		log_err("Received short packet (%zd bytes) from %d:%d\n",
			len, sq.sq_node, sq.sq_port);
		return -1;
	}

	opcode = buf[0] << 8 | buf[1];
	if (opcode == OP_ERROR) {
		buf[len] = '\0';
		int err = buf[2] << 8 | buf[3];
		/* "End of Transfer" is not an error, used with stat(2)-like calls */
		if (err == ERROR_END_OF_TRANSFER)
			log_info("Reader received end of transfer from %d:%d\n", sq.sq_node, sq.sq_port);
		else
			log_err("Remote returned an error: %d - %s\n", err, buf + 4);
		return -1;
	} else if (opcode != OP_ACK) {
		log_err("Expected ACK, got %d\n", opcode);
		tftp_send_error(client->sock, TFTP_ERROR_EBADOP, "Expected ACK opcode");
		return -1;
	}

	last = buf[2] << 8 | buf[3];
	log_debug("Got ack for %d from %d:%d\n", last, sq.sq_node, sq.sq_port);

	/* We've sent enough data for rsize already */
	if (last * client->blksize > client->rsize)
		return 0;

	for (block = last; block < (unsigned int)last + client->wsize; block++) {
		size_t offset = client->seek + block * client->blksize;
		size_t response_size = 0;
		/* Check if need to limit response size based for requested rsize */
		if ((block + 1) * client->blksize > client->rsize)
			response_size = client->rsize % client->blksize;

		n = tftp_send_data(client, block + 1,
				   offset, response_size);
		if (n < 0) {
			log_err("Sent block %d failed: %zd\n", block + 1, n);
			break;
		}
		log_debug("Sent block %d of %zd to %d:%d\n", block + 1, n, sq.sq_node, sq.sq_port);
		if (n == 0)
			break;
		/* We've sent enough data for rsize already */
		if ((block + 1) * client->blksize > client->rsize)
			break;
	}

	return 1;
}

static int handle_writer(struct tftp_client *client)
{
	struct sockaddr_qrtr sq;
	uint16_t block;
	size_t payload;
	uint8_t *buf = client->blk_buf;
	socklen_t sl;
	ssize_t len;
	int opcode;
	int ret;

	sl = sizeof(sq);
	len = recvfrom(client->sock, buf, client->blksize + 4, 0, (void *)&sq, &sl);
	if (len < 0) {
		ret = -errno;
		if (ret != -ENETRESET)
			log_err("recvfrom failed when handling writer: %d\n", ret);
		return -1;
	}

	/* Drop unsolicited messages, and keep the transfer */
	if (sq.sq_node != client->sq.sq_node ||
	    sq.sq_port != client->sq.sq_port)
		return 1;

	client->last_active_ms = now_ms();

	/*
	 * Need at least opcode and block fields; without this a short packet
	 * makes payload (len - 4) underflow and the memcpy below runs wild.
	 */
	if (len < 4) {
		log_err("Received short packet (%zd bytes) from %d:%d\n",
			len, sq.sq_node, sq.sq_port);
		tftp_send_error(client->sock, TFTP_ERROR_EBADOP, "Malformed packet");
		return -1;
	}

	opcode = buf[0] << 8 | buf[1];
	block = buf[2] << 8 | buf[3];
	if (opcode != OP_DATA) {
		log_err("Expected DATA opcode, got %d\n", opcode);
		tftp_send_error(client->sock, TFTP_ERROR_EBADOP, "Expected DATA opcode");
		return -1;
	}

	payload = len - 4;
	buf += 4;

	/* Check if we recieved expected block */
	if (block != client->blk_expected) {
		uint16_t blk_expected = client->blk_expected;

		log_err("Block number out of sequence: %d (expected %d)\n", block, blk_expected);
		tftp_send_error(client->sock, TFTP_ERROR_EBADOP, "Block number out of sequence");

		/* Set blk_expected to beginning of current window */
		if ((blk_expected % client->wsize) == 0)
			blk_expected = (uint16_t)((int)blk_expected - (int)client->wsize - 1);
		else
			blk_expected -= (blk_expected % client->wsize) - 1;

		client->blk_expected = blk_expected;
		client->blk_offset = 0;

		return -1;
	}

	client->blk_expected++;

	/* Copy the data to the destination buffer */
	memcpy(client->rw_buf + client->blk_offset, buf, payload);
	client->blk_offset += payload;

	/* Write to file if all the wsize blocks are recieved
	 * or received buffer that is less than blksize */
	if ((block % client->wsize == 0) || (payload < client->blksize)) {
		if (!translate_write_allowed(client->fd, client->blk_offset)) {
			log_err("write over the budget refused from %d:%d\n", sq.sq_node, sq.sq_port);
			tftp_send_error(client->sock, TFTP_ERROR_ENOSPACE, "Disk full or write error");
			return -1;
		}

		ret = write(client->fd, client->rw_buf, client->blk_offset);
		if (ret < 0) {
			log_err("failed to write data: %s\n", strerror(errno));
			tftp_send_error(client->sock, TFTP_ERROR_ENOSPACE, "Disk full or write error");
			return -1;
		}

		client->blk_offset = 0;
		tftp_send_ack(client->sock, block);
	}

	return payload == client->blksize ? 1 : 0;
}

static void client_close_and_free(struct tftp_client *client)
{
	list_del(&client->node);
	close(client->sock);
	close(client->fd);
	free (client->blk_buf);
	free (client->rw_buf);
	free(client->rw_name);
	free(client);
}

/* Ends the transfers of a node, or of one port with @any_port false. */
static void close_sessions(unsigned int node, unsigned int port, bool any_port)
{
	struct tftp_client *client;
	struct tftp_client *next;
	struct list_head *lists[] = { &readers, &writers };
	size_t i;

	for (i = 0; i < sizeof(lists) / sizeof(lists[0]); i++) {
		list_for_each_entry_safe(client, next, lists[i], node) {
			if (client->sq.sq_node == node &&
			    (any_port || client->sq.sq_port == port))
				client_close_and_free(client);
		}
	}
}

static void reap_idle_sessions(long long now)
{
	struct tftp_client *client;
	struct tftp_client *next;
	struct list_head *lists[] = { &readers, &writers };
	size_t i;

	for (i = 0; i < sizeof(lists) / sizeof(lists[0]); i++) {
		list_for_each_entry_safe(client, next, lists[i], node) {
			if (now - client->last_active_ms >= SESSION_IDLE_MS) {
				log_err("closing an idle transfer of %d:%d\n",
					client->sq.sq_node, client->sq.sq_port);
				client_close_and_free(client);
			}
		}
	}
}

/*
 * The name service tells a published service about a client or a whole node
 * going away, as when the modem restarts. It runs on this node, so anything
 * else that claims the control port is ignored.
 */
static int handle_control(void *buf, size_t len, const struct sockaddr_qrtr *sq,
			  unsigned int local_node)
{
	struct qrtr_packet pkt;
	int ret;

	if (sq->sq_node != local_node) {
		log_err("control message from node %d ignored\n", sq->sq_node);
		return 0;
	}

	/* A packet that does not decode is dropped, like any other bad input */
	ret = qrtr_decode(&pkt, buf, len, sq);
	if (ret < 0) {
		fprintf(stderr, "unable to decode qrtr packet\n");
		return 0;
	}

	switch (pkt.type) {
	case QRTR_TYPE_BYE:
		log_debug("got bye for %d\n", pkt.node);
		close_sessions(pkt.node, 0, true);
		break;
	case QRTR_TYPE_DEL_CLIENT:
		log_debug("got del_client for %d:%d\n", pkt.node, pkt.port);
		close_sessions(pkt.node, pkt.port, false);
		break;
	}

	return 0;
}

static void print_usage(void)
{
	extern const char *__progname;

	fprintf(stderr, "Usage: %s [-d] [-h]\n", __progname);
	fprintf(stderr, " -d\tPrint detailed debug information\n");
	fprintf(stderr, " -h\tPrint this usage info\n");
}

int main(int argc, char **argv)
{
	struct tftp_client *client;
	struct tftp_client *next;
	struct sockaddr_qrtr sq;
	struct timeval reap_tv;
	unsigned int local_node;
	socklen_t sl;
	ssize_t len;
	char buf[4096];
	fd_set rfds;
	int nfds;
	int opcode;
	int opt;
	int ret;
	int fd;

	while ((opt = getopt(argc, argv, "dh")) != -1) {
		switch (opt) {
		case 'd':
			tftp_debug = true;
			break;
		case 'h':
			print_usage();
			return 0;
		default:
			print_usage();
			return 1;
		}
	}

	if (optind != argc) {
		print_usage();
		return 1;
	}

	fd = qrtr_open(0);
	if (fd < 0) {
		fprintf(stderr, "failed to open qrtr socket\n");
		exit(1);
	}

	ret = qrtr_publish(fd, 4096, 1, 0);
	if (ret < 0) {
		fprintf(stderr, "failed to publish service registry service\n");
		exit(1);
	}

	sl = sizeof(sq);
	if (getsockname(fd, (void *)&sq, &sl) < 0) {
		fprintf(stderr, "failed to read the local node\n");
		exit(1);
	}
	local_node = sq.sq_node;

	for (;;) {
		FD_ZERO(&rfds);
		FD_SET(fd, &rfds);
		nfds = fd;

		list_for_each_entry(client, &writers, node) {
			FD_SET(client->sock, &rfds);
			nfds = MAX(nfds, client->sock);
		}

		list_for_each_entry(client, &readers, node) {
			FD_SET(client->sock, &rfds);
			nfds = MAX(nfds, client->sock);
		}

		/* No timer without a transfer: an idle phone is not woken for this */
		reap_tv = (struct timeval){ .tv_sec = REAP_INTERVAL_SEC };
		ret = select(nfds + 1, &rfds, NULL, NULL,
			     list_empty(&readers) && list_empty(&writers) ? NULL : &reap_tv);
		if (ret < 0) {
			if (errno == EINTR) {
				continue;
			} else {
				log_err("select failed\n");
				break;
			}
		}

		list_for_each_entry_safe(client, next, &writers, node) {
			if (FD_ISSET(client->sock, &rfds)) {
				ret = handle_writer(client);
				if (ret <= 0)
					client_close_and_free(client);
			}
		}

		list_for_each_entry_safe(client, next, &readers, node) {
			if (FD_ISSET(client->sock, &rfds)) {
				ret = handle_reader(client);
				if (ret <= 0)
					client_close_and_free(client);
			}
		}

		reap_idle_sessions(now_ms());

		if (FD_ISSET(fd, &rfds)) {
			sl = sizeof(sq);
			/* Reserve one byte so an ERROR message can be NUL-terminated */
			len = recvfrom(fd, buf, sizeof(buf) - 1, 0, (void *)&sq, &sl);
			if (len < 0) {
				ret = -errno;
				if (ret != -ENETRESET)
					fprintf(stderr, "recvfrom failed on control socket: %d\n", ret);
				return ret;
			}

			if (sq.sq_port == QRTR_PORT_CTRL) {
				ret = handle_control(buf, len, &sq, local_node);
				if (ret < 0)
					return ret;
			} else {
				if (len < 2)
					continue;

				/* char may be signed, and opcodes are unsigned */
				opcode = (uint8_t)buf[0] << 8 | (uint8_t)buf[1];
				switch (opcode) {
				case OP_RRQ:
					handle_rrq(buf, len, &sq);
					break;
				case OP_WRQ:
					handle_wrq(buf, len, &sq);
					break;
				case OP_ERROR:
					/* Need the error code. The message follows it */
					if (len < 4)
						break;
					buf[len] = '\0';
					log_err("received error %d from %d:%d: %s\n",
						(uint8_t)buf[2] << 8 | (uint8_t)buf[3],
						sq.sq_node, sq.sq_port, buf + 4);
					break;
				default:
					log_err("unhandled op %d from %d:%d\n",
						opcode, sq.sq_node, sq.sq_port);
					break;
				}
			}
		}
	}

	close(fd);

	return 0;
}
