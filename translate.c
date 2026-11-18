// SPDX-License-Identifier: BSD-3-Clause
/*
 * Copyright (c) 2019, Linaro Ltd.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE /* asprintf() */
#endif
#include <sys/stat.h>
#include <sys/types.h>
#include <dirent.h>
#include <err.h>
#include <errno.h>
#include <fcntl.h>
#include <libgen.h>
#include <limits.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "translate.h"
#include "xz-decompress.h"
#include "zstd-decompress.h"

#define READONLY_PATH	"/readonly/firmware/image/"
#define READWRITE_PATH	"/readwrite/"
#define UPDATES_DIR	"updates/"
#define READONLY_FW_BASE	"/readonly/firmware/"
#define READONLY_MODEM_PATH	READONLY_FW_BASE "modem_pr"
#define READONLY_VENDOR_PATH		"/readonly/vendor/firmware/"
#define READONLY_VENDOR_MNT_PATH	"/readonly/vendor/firmware_mnt/image/"

#ifndef ANDROID
/* The host tests (tests/, fuzz/) use directories of their own */
#ifndef FIRMWARE_BASE
#define FIRMWARE_BASE	"/lib/firmware/"
#endif
#ifndef TQFTPSERV_RW_DIR
#define TQFTPSERV_RW_DIR	"/var/lib/tqftpserv"
#endif
#else
#define FIRMWARE_BASE	"/vendor/firmware/"
#define TQFTPSERV_RW_DIR	"/data/vendor/tmp/tqftpserv"
#endif

#ifndef REMOTEPROC_CLASS_DIR
#define REMOTEPROC_CLASS_DIR	"/sys/class/remoteproc"
#endif
#ifndef FW_PATH_PARAM
#define FW_PATH_PARAM	"/sys/module/firmware_class/parameters/path"
#endif

static int open_maybe_compressed(const char *path);

static void read_fw_path_from_sysfs(char *outbuffer, size_t bufsize)
{
	size_t pathsize;
	FILE *f;

	/* Empty unless a path is read below */
	outbuffer[0] = '\0';

	f = fopen(FW_PATH_PARAM, "rt");
	if (!f)
		return;
	pathsize = fread(outbuffer, sizeof(char), bufsize, f);
	fclose(f);
	if (pathsize == 0)
		return;
	/* truncate newline */
	outbuffer[pathsize - 1] = '\0';
}

/**
 * translate_readonly() - open "file" residing with remoteproc firmware
 * @file:	file requested, stripped of "/readonly/image/" prefix
 *
 * It is assumed that the readonly files requested by the client resides under
 * /lib/firmware in the same place as its associated remoteproc firmware.  This
 * function scans through all entries under /sys/class/remoteproc and read the
 * dirname of each "firmware" file in an attempt to find, and open(2), the
 * requested file.
 *
 * As these files are readonly, it's not possible to pass flags to open(2).
 *
 * Return: opened fd on success, -1 otherwise
 */
static int translate_readonly(const char *file)
{
	char firmware_value[PATH_MAX];
	char *firmware_value_copy = NULL;
	char *firmware_path;
	char firmware_attr[32];
	char path[PATH_MAX];
	char fw_sysfs_path[PATH_MAX];
	struct dirent *de;
	int firmware_fd;
	DIR *class_dir;
	int class_fd;
	ssize_t n;
	int fd = -1;

	read_fw_path_from_sysfs(fw_sysfs_path, sizeof(fw_sysfs_path));

	class_fd = open(REMOTEPROC_CLASS_DIR, O_RDONLY | O_DIRECTORY);
	if (class_fd < 0) {
		warn("failed to open remoteproc class");
		return -1;
	}

	class_dir = fdopendir(class_fd);
	if (!class_dir) {
		warn("failed to opendir");
		close(class_fd);
		return -1;
	}

	while ((de = readdir(class_dir)) != NULL) {
		if (!strcmp(de->d_name, ".") || !strcmp(de->d_name, ".."))
			continue;

		if (strlen(de->d_name) + sizeof("/firmware") > sizeof(firmware_attr))
			continue;
		strcpy(firmware_attr, de->d_name);
		strcat(firmware_attr, "/firmware");

		firmware_fd = openat(class_fd, firmware_attr, O_RDONLY);
		if (firmware_fd < 0)
			continue;

		n = read(firmware_fd, firmware_value, sizeof(firmware_value) - 1);
		close(firmware_fd);
		if (n < 0) {
			continue;
		}
		firmware_value[n] = '\0';

		free(firmware_value_copy);
		firmware_value_copy = strdup(firmware_value);
		firmware_path = dirname(firmware_value_copy);

		/* first try path from sysfs */
		if ((strlen(fw_sysfs_path) > 0) &&
		    (strlen(fw_sysfs_path) + 1 + strlen(firmware_path) + 1 + strlen(file) + 1 < sizeof(path))) {
			strcpy(path, fw_sysfs_path);
			strcat(path, "/");
			strcat(path, firmware_path);
			strcat(path, "/");
			strcat(path, file);

			fd = open_maybe_compressed(path);
			if (fd >= 0)
				break;
			if (errno != ENOENT)
				warn("failed to open %s", path);
		}

		/* now try with base path. dirname() of an empty name is "." */
		if (strlen(FIRMWARE_BASE) + strlen(UPDATES_DIR) + strlen(firmware_path) + 1 +
		    strlen(file) + 1 > sizeof(path))
			continue;

		strcpy(path, FIRMWARE_BASE);
		strcat(path, UPDATES_DIR);
		strcat(path, firmware_path);
		strcat(path, "/");
		strcat(path, file);

		fd = open_maybe_compressed(path);
		if (fd < 0) {
			strcpy(path, FIRMWARE_BASE);
			strcat(path, firmware_path);
			strcat(path, "/");
			strcat(path, file);

			fd = open_maybe_compressed(path);
		}
		if (fd >= 0)
			break;

		if (errno != ENOENT)
			warn("failed to open %s", path);
	}

	free(firmware_value_copy);
	closedir(class_dir);

	return fd;
}

/**
 * open_rw_parent() - open the directory holding a file in the readwrite directory
 * @file:	relative path of the file, with /readwrite/ stripped
 * @name:	set to the last path component of @file
 *
 * Walks @file one component at a time from the readwrite directory and
 * refuses symbolic links, so the directory returned is always inside the
 * readwrite directory.
 *
 * Return: directory fd on success, -1 otherwise
 */
static int open_rw_parent(const char *file, const char **name)
{
	char component[NAME_MAX + 1];
	const char *slash;
	size_t len;
	int dirfd;
	int fd;
	int err;

	dirfd = open(TQFTPSERV_RW_DIR, O_RDONLY | O_DIRECTORY);
	if (dirfd < 0) {
		warn("failed to open tqftpserv readwrite directory");
		return -1;
	}

	while ((slash = strchr(file, '/')) != NULL) {
		len = slash - file;
		if (len == 0 || len > NAME_MAX) {
			errno = EINVAL;
			goto err;
		}
		memcpy(component, file, len);
		component[len] = '\0';

		fd = openat(dirfd, component, O_RDONLY | O_DIRECTORY | O_NOFOLLOW);
		if (fd < 0)
			goto err;
		close(dirfd);
		dirfd = fd;
		file = slash + 1;
	}

	if (*file == '\0') {
		errno = EINVAL;
		goto err;
	}

	*name = file;
	return dirfd;

err:
	err = errno;
	close(dirfd);
	errno = err;
	return -1;
}

/* The size of an open file, by seeking: the domain's policy has no getattr on its files */
static off_t rw_file_size(int fd)
{
	off_t current = lseek(fd, 0, SEEK_CUR);
	off_t end = lseek(fd, 0, SEEK_END);

	if (current < 0 || lseek(fd, current, SEEK_SET) < 0)
		return -1;
	return end;
}

/* Deeper than this the readwrite directory counts as full */
#define RW_MAX_DEPTH 8

/*
 * Adds up the directory at @path. Directories are opened with opendir(), not
 * with open() and fdopendir(): bionic's fdopendir() calls fstat(), and the
 * domain's policy has no getattr on its files. A subdirectory that does not
 * open is not reachable by the server either.
 */
static int rw_usage_at(const char *path, int depth, long long *bytes, int *files)
{
	char sub[PATH_MAX];
	struct dirent *de;
	off_t size;
	DIR *dir;
	int ret = 0;
	int fd;

	dir = opendir(path);
	if (!dir)
		return depth > 0 || errno == ENOENT ? 0 : -1;

	while ((de = readdir(dir)) != NULL) {
		if (!strcmp(de->d_name, ".") || !strcmp(de->d_name, ".."))
			continue;
		(*files)++;
		/* A link is DT_LNK, so links are not followed */
		if (de->d_type == DT_DIR) {
			if (depth >= RW_MAX_DEPTH ||
			    snprintf(sub, sizeof(sub), "%s/%s", path, de->d_name) >= (int)sizeof(sub) ||
			    rw_usage_at(sub, depth + 1, bytes, files) < 0) {
				ret = -1;
				break;
			}
			continue;
		}
		if (de->d_type != DT_REG)
			continue;
		fd = openat(dirfd(dir), de->d_name, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
		if (fd < 0)
			continue;
		size = rw_file_size(fd);
		close(fd);
		if (size > 0)
			*bytes += size;
	}
	closedir(dir);

	return ret;
}

/**
 * rw_usage() - add up the readwrite directory
 * @bytes:	size of its files
 * @files:	number of its entries
 *
 * The server creates no subdirectories, but a populated directory may have
 * some, so they count too. Links are not followed. Sizes count in full: a
 * sparse file still reads back as that large.
 *
 * Return: 0 on success, -1 otherwise
 */
static int rw_usage(long long *bytes, int *files)
{
	*bytes = 0;
	*files = 0;

	return rw_usage_at(TQFTPSERV_RW_DIR, 0, bytes, files);
}

/**
 * translate_write_allowed() - check a write against the readwrite budgets
 * @fd:		file about to be written at its current offset
 * @len:	bytes about to be written
 *
 * Return: true if the write stays within the budgets
 */
bool translate_write_allowed(int fd, size_t len)
{
	long long end;
	long long used;
	off_t offset;
	off_t size;
	int files;

	offset = lseek(fd, 0, SEEK_CUR);
	size = rw_file_size(fd);
	if (offset < 0 || size < 0 || rw_usage(&used, &files) < 0)
		return false;
	end = offset + (long long)len;
	if (end > TQFTPSERV_MAX_FILE_BYTES)
		return false;

	return end <= size || used + end - size <= TQFTPSERV_MAX_RW_BYTES;
}

/**
 * translate_readwrite() - open "file" from the persistent readwrite directory
 * @file:	relative path of the requested file, with /readwrite/ stripped
 * @flags:	flags to be passed to open(2)
 *
 * Symbolic links are not followed.
 *
 * Return: opened fd on success, -1 otherwise
 */
static int translate_readwrite(const char *file, int flags)
{
	const char *name;
	long long used;
	int dirfd;
	int files;
	int ret;
	int fd;
	int err;

	ret = mkdir(TQFTPSERV_RW_DIR, 0700);
	if (ret < 0 && errno != EEXIST) {
		warn("failed to create tqftpserv readwrite directory");
		return -1;
	}

	dirfd = open_rw_parent(file, &name);
	if (dirfd < 0) {
		warn("failed to open %s", file);
		return -1;
	}

	fd = openat(dirfd, name, (flags & ~O_CREAT) | O_NOFOLLOW);
	if (fd < 0 && errno == ENOENT && (flags & O_CREAT)) {
		if (rw_usage(&used, &files) < 0 || files >= TQFTPSERV_MAX_RW_FILES) {
			close(dirfd);
			errno = ENOSPC;
			warn("too many files for %s", file);
			return -1;
		}
		fd = openat(dirfd, name, flags | O_NOFOLLOW, 0600);
	}
	err = errno;
	close(dirfd);
	errno = err;
	if (fd < 0)
		warn("failed to open %s", file);

	return fd;
}

/**
 * normalize_and_sanitize_path() - collapse repeated slashes, then sanitize
 * @path:	path requested by the client
 * @out:	buffer to hold the normalized path
 * @out_sz:	size of @out
 *
 * Some modem firmware constructs request paths with consecutive slashes,
 * for example "/readwrite//safe/sfs/uim/simlock/..." (a leading slash on
 * the remainder joined onto the "/readwrite/" prefix). sanitize_path()
 * rejects empty components, so such requests failed with
 * TFTP_ERROR_EACCESS instead of being served, or cleanly returning
 * ENOENT when the file does not exist.
 *
 * Collapsing each run of slashes to a single slash before sanitizing keeps
 * the protection sanitize_path() provides: "/readwrite//etc/passwd"
 * becomes "/readwrite/etc/passwd", whose remainder after stripping the
 * namespace prefix ("etc/passwd") stays relative to the namespace base
 * directory instead of becoming absolute. ".." components are still
 * rejected by sanitize_path() on the normalized path.
 *
 * Return: 0 if the path is safe, -1 if it is too long or unsafe
 */
int normalize_and_sanitize_path(const char *path, char *out, size_t out_sz)
{
	const char *p = path;
	size_t i = 0;
	bool prev_slash = false;

	if (!path || !out || out_sz == 0)
		return -1;

	while (*p) {
		if (*p == '/') {
			if (!prev_slash) {
				if (i + 1 >= out_sz)
					return -1;
				out[i++] = '/';
				prev_slash = true;
			}
		} else {
			if (i + 1 >= out_sz)
				return -1;
			out[i++] = *p;
			prev_slash = false;
		}
		p++;
	}
	out[i] = '\0';

	return sanitize_path(out);
}

/**
 * sanitize_path() - check a requested path for directory traversal
 * @path:	path to check
 *
 * Rejects any ".." path component, whether leading, in the middle or
 * trailing. Also rejects an empty path component (a "//" sequence): once
 * the namespace prefix is stripped, a leading slash in the remainder
 * would turn the openat(2) in translate_readwrite() into an absolute
 * open that escapes the readwrite directory (e.g. "/readwrite//etc/passwd"
 * strips to "/etc/passwd"). Requests are always absolute, so a single
 * leading slash is expected and allowed; every interior component must be
 * non-empty. Applied uniformly to every namespace served.
 *
 * Return: 0 if the path is safe, -1 if it attempts traversal
 */
int sanitize_path(const char *path)
{
	const char *p = path;

	/* Requests are absolute; consume the expected single leading slash. */
	if (*p == '/')
		p++;

	while (*p) {
		/* Empty component ("//"): would yield an absolute openat path. */
		if (*p == '/')
			return -1;

		if (p[0] == '.' && p[1] == '.' &&
		    (p[2] == '/' || p[2] == '\0'))
			return -1;

		p = strchr(p, '/');
		if (!p)
			break;
		p++;
	}

	return 0;
}

/**
 * translate_open() - open file after translating path
 *
 * Strips /readonly/firmware/image/ and searches among remoteproc firmware.
 * Strips /readonly/firmware/modem_pr and searches among remoteproc firmware
 * using the modem_pr relative path (e.g., maps to READONLY_FW_BASE/<fw_dir>/modem_pr/...).
 * Strips /readonly/vendor/firmware/ and /readonly/vendor/firmware_mnt/image/
 * and searches among remoteproc firmware.
 * Replaces /readwrite/ with a persistent directory.
 */
int translate_open(const char *path, int flags)
{
	if (sanitize_path(path) < 0) {
		warnx("path traversal attempt rejected: %s", path);
		errno = EACCES;
		return -1;
	}

	if (!strncmp(path, READONLY_PATH, strlen(READONLY_PATH)))
		return translate_readonly(path + strlen(READONLY_PATH));
	else if (!strncmp(path, READONLY_MODEM_PATH, strlen(READONLY_MODEM_PATH)))
		return translate_readonly(path + strlen(READONLY_FW_BASE));
	else if (!strncmp(path, READWRITE_PATH, strlen(READWRITE_PATH)))
		return translate_readwrite(path + strlen(READWRITE_PATH), flags);
	else if (!strncmp(path, READONLY_VENDOR_MNT_PATH, strlen(READONLY_VENDOR_MNT_PATH)))
		return translate_readonly(path + strlen(READONLY_VENDOR_MNT_PATH));
	else if (!strncmp(path, READONLY_VENDOR_PATH, strlen(READONLY_VENDOR_PATH)))
		return translate_readonly(path + strlen(READONLY_VENDOR_PATH));

	fprintf(stderr, "invalid path %s, rejecting\n", path);
	errno = ENOENT;
	return -1;
}

/**
 * translate_unlink() - delete a file after translating path
 * @path:	path requested by the client
 *
 * Only files in the readwrite directory can be deleted. A symbolic link is
 * deleted itself, never its target, and directories are refused.
 *
 * Return: 0 on success, -1 otherwise
 */
int translate_unlink(const char *path)
{
	const char *name;
	int dirfd;
	int ret;
	int err;

	if (sanitize_path(path) < 0 ||
	    strncmp(path, READWRITE_PATH, strlen(READWRITE_PATH))) {
		warnx("unlink of %s rejected", path);
		errno = EACCES;
		return -1;
	}

	dirfd = open_rw_parent(path + strlen(READWRITE_PATH), &name);
	if (dirfd < 0)
		return -1;

	ret = unlinkat(dirfd, name, 0);
	err = errno;
	close(dirfd);
	errno = err;

	return ret;
}

/**
 * translate_rw_name() - the file a read-write path names
 * @path:	requested path, checked by sanitize_path()
 * @out:	buffer of PATH_MAX bytes for the name below /readwrite/
 *
 * Drops empty and "." components, so every spelling of a file gives one
 * name. Links are not followed and the server cannot make hard links, so two
 * equal names are the same file. A path outside /readwrite/ gives an empty
 * name.
 *
 * Return: 0 on success, -1 if the name does not fit
 */
int translate_rw_name(const char *path, char *out)
{
	const char *p;
	size_t n = 0;
	size_t len;

	out[0] = '\0';
	if (strncmp(path, READWRITE_PATH, strlen(READWRITE_PATH)))
		return 0;

	for (p = path + strlen(READWRITE_PATH); *p; p += len + (p[len] == '/')) {
		len = strcspn(p, "/");
		if (len == 0 || (len == 1 && p[0] == '.'))
			continue;
		if (n + 1 + len >= PATH_MAX)
			return -1;
		if (n)
			out[n++] = '/';
		memcpy(out + n, p, len);
		n += len;
		out[n] = '\0';
	}

	return 0;
}

/* linux-firmware uses .xz as file extension */
#define XZ_EXTENSION ".xz"
/* linux-firmware uses .zst as file extension */
#define ZSTD_EXTENSION ".zst"

/**
 * open_maybe_compressed() - open a file and maybe decompress it if necessary
 * @filename:	path to a file that may be compressed (should not include compression format extension)
 *
 * Return: opened fd on success, -1 on error
 */
static int open_maybe_compressed(const char *path)
{
	char *path_with_extension = NULL;
	int fd = -1;
	int ret;

	if (access(path, F_OK) == 0)
		return open(path, O_RDONLY);

	ret = asprintf(&path_with_extension, "%s%s", path, XZ_EXTENSION);
	if (ret < 0)
		return ret;

	if (access(path_with_extension, F_OK) == 0)
		fd = xz_decompress_file(path_with_extension);

	free(path_with_extension);

	if (fd != -1)
		return fd;

	ret = asprintf(&path_with_extension, "%s%s", path, ZSTD_EXTENSION);
	if (ret < 0)
		return ret;

	if (access(path_with_extension, F_OK) == 0)
		fd = zstd_decompress_file(path_with_extension);

	free(path_with_extension);

	return fd;
}
