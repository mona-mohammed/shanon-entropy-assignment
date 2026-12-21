#include "detector.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

/* Shannon-Entropy Assignment
 * Student: Mona Mohamed
 * ID: 23012188
 */

double shannon_entropy(const uint8_t *buf, size_t len)
{
    size_t counts[256] = {0};
    double entropy = 0.0;

    if (buf == NULL || len == 0)
        return 0.0;

    for (size_t i = 0; i < len; i++)
        counts[buf[i]]++;

    for (size_t i = 0; i < 256; i++) {
        if (counts[i] != 0) {
            double probability = (double)counts[i] / (double)len;
            entropy -= probability * log2(probability);
        }
    }

    return entropy;
}

int looks_encrypted(const char *path, double threshold)
{
    enum { MAX_SAMPLE = 1024 * 1024 };
    size_t counts[256] = {0};
    unsigned char buffer[8192];
    size_t total = 0;
    struct stat st;
    int fd = -1;
    int result = -1;

    if (path == NULL)
        return -1;

    /* lstat() deliberately does not follow symlinks. */
    if (lstat(path, &st) != 0 || !S_ISREG(st.st_mode))
        return -1;

    fd = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0)
        return -1;

    /* Protect against a path being swapped between lstat() and open(). */
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode))
        goto cleanup;

    while (total < MAX_SAMPLE) {
        size_t want = sizeof buffer;
        ssize_t got;

        if (want > MAX_SAMPLE - total)
            want = MAX_SAMPLE - total;

        do {
            got = read(fd, buffer, want);
        } while (got < 0 && errno == EINTR);

        if (got < 0)
            goto cleanup;
        if (got == 0)
            break;

        for (ssize_t i = 0; i < got; i++)
            counts[buffer[i]]++;
        total += (size_t)got;
    }

    if (total == 0) {
        result = 0;
    } else {
        double entropy = 0.0;
        for (size_t i = 0; i < 256; i++) {
            if (counts[i] != 0) {
                double probability = (double)counts[i] / (double)total;
                entropy -= probability * log2(probability);
            }
        }
        result = entropy >= threshold ? 1 : 0;
    }

cleanup:
    close(fd);
    return result;
}

size_t scan_dir(const char *dir, double threshold,
                char **flagged, size_t max)
{
    DIR *stream;
    struct dirent *entry;
    size_t stored = 0;

    if (dir == NULL || flagged == NULL || max == 0)
        return 0;

    stream = opendir(dir);
    if (stream == NULL)
        return 0;

    while (stored < max && (entry = readdir(stream)) != NULL) {
        size_t dir_len;
        size_t name_len;
        size_t path_len;
        char *path;

        if (strcmp(entry->d_name, ".") == 0 ||
            strcmp(entry->d_name, "..") == 0)
            continue;

        dir_len = strlen(dir);
        name_len = strlen(entry->d_name);
        if (dir_len > SIZE_MAX - name_len - 2)
            continue;
        path_len = dir_len + 1 + name_len + 1;

        path = malloc(path_len);
        if (path == NULL)
            break;
        memcpy(path, dir, dir_len);
        path[dir_len] = '/';
        memcpy(path + dir_len + 1, entry->d_name, name_len + 1);

        if (looks_encrypted(path, threshold) == 1)
            flagged[stored++] = path;
        else
            free(path);
    }

    closedir(stream);
    return stored;
}
