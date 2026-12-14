#define _POSIX_C_SOURCE 200809L
#include "cgroup_reader.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <unistd.h>
#include <dirent.h>
#include <sys/stat.h>

bool is_cgroup_v2_available(void) {
    char controllers_path[MAX_PATH_LEN];
    snprintf(controllers_path, sizeof(controllers_path), "%s/cgroup.controllers", CGROUP_ROOT);
    return access(controllers_path, F_OK) == 0;
}

static int read_uint64_or_max(const char *filepath, uint64_t *val, bool *is_max) {
    FILE *fp = fopen(filepath, "r");
    if (!fp) {
        return -errno;
    }

    char buf[64];
    if (fgets(buf, sizeof(buf), fp) == NULL) {
        int err = ferror(fp) ? -EIO : -ENODATA;
        fclose(fp);
        return err;
    }
    fclose(fp);

    buf[strcspn(buf, "\r\n")] = 0;

    if (strcmp(buf, "max") == 0) {
        if (is_max) *is_max = true;
        *val = 0;
        return 0;
    }

    if (is_max) *is_max = false;
    char *endptr;
    errno = 0;
    *val = strtoull(buf, &endptr, 10);
    if (errno != 0 || endptr == buf) {
        return -EINVAL;
    }
    return 0;
}

static int parse_cpu_stat(const char *cg_dir, CgroupStats *stats) {
    char filepath[MAX_PATH_LEN];
    snprintf(filepath, sizeof(filepath), "%s/cpu.stat", cg_dir);

    FILE *fp = fopen(filepath, "r");
    if (!fp) {
        return -errno;
    }

    char line[128];
    char key[64];
    uint64_t value;

    while (fgets(line, sizeof(line), fp)) {
        if (sscanf(line, "%63s %lu", key, &value) == 2) {
            if (strcmp(key, "usage_usec") == 0) {
                stats->cpu_usage_usec = value;
            } else if (strcmp(key, "user_usec") == 0) {
                stats->cpu_user_usec = value;
            } else if (strcmp(key, "system_usec") == 0) {
                stats->cpu_system_usec = value;
            }
        }
    }
    fclose(fp);
    return 0;
}

int read_cgroup_stats(const char *rel_path, CgroupStats *stats) {
    memset(stats, 0, sizeof(CgroupStats));
    stats->valid = false;

    if (strstr(rel_path, "..") != NULL) {
        snprintf(stats->error_msg, sizeof(stats->error_msg), "Invalid path: '..' traversal is not allowed");
        return -EINVAL;
    }

    if (strcmp(rel_path, "/") == 0 || strlen(rel_path) == 0) {
        snprintf(stats->path, sizeof(stats->path), "%s", CGROUP_ROOT);
        snprintf(stats->name, sizeof(stats->name), "/");
    } else {
        const char *clean_rel = (rel_path[0] == '/') ? rel_path + 1 : rel_path;
        snprintf(stats->path, sizeof(stats->path), "%s/%s", CGROUP_ROOT, clean_rel);
        snprintf(stats->name, sizeof(stats->name), "/%s", clean_rel);
    }

    struct stat st;
    if (stat(stats->path, &st) != 0 || !S_ISDIR(st.st_mode)) {
        snprintf(stats->error_msg, sizeof(stats->error_msg), "Cgroup directory not found: %s", stats->name);
        return -ENOENT;
    }

    if (parse_cpu_stat(stats->path, stats) != 0) {
        stats->cpu_usage_usec = 0;
    }

    char mem_curr_path[MAX_PATH_LEN], mem_max_path[MAX_PATH_LEN];
    snprintf(mem_curr_path, sizeof(mem_curr_path), "%s/memory.current", stats->path);
    snprintf(mem_max_path, sizeof(mem_max_path), "%s/memory.max", stats->path);

    if (read_uint64_or_max(mem_curr_path, &stats->mem_current, NULL) == 0) {
        if (read_uint64_or_max(mem_max_path, &stats->mem_max, &stats->mem_unlimited) != 0) {
            stats->mem_unlimited = true;
        }
        if (!stats->mem_unlimited && stats->mem_max > 0) {
            stats->mem_percent = ((double)stats->mem_current / (double)stats->mem_max) * 100.0;
        }
    }

    char pids_curr_path[MAX_PATH_LEN], pids_max_path[MAX_PATH_LEN];
    snprintf(pids_curr_path, sizeof(pids_curr_path), "%s/pids.current", stats->path);
    snprintf(pids_max_path, sizeof(pids_max_path), "%s/pids.max", stats->path);

    if (read_uint64_or_max(pids_curr_path, &stats->pids_current, NULL) == 0) {
        if (read_uint64_or_max(pids_max_path, &stats->pids_max, &stats->pids_unlimited) != 0) {
            stats->pids_unlimited = true;
        }
    }

    stats->valid = true;
    return 0;
}

void compute_cpu_percentage(CgroupStats *prev, CgroupStats *curr, double elapsed_sec) {
    if (!prev || !curr || elapsed_sec <= 0.0) return;
    if (curr->cpu_usage_usec >= prev->cpu_usage_usec) {
        double delta_usec = (double)(curr->cpu_usage_usec - prev->cpu_usage_usec);
        double elapsed_usec = elapsed_sec * 1000000.0;
        curr->cpu_percent = (delta_usec / elapsed_usec) * 100.0;
    }
}

int list_sub_cgroups(const char *rel_path, char subgroups[][256], int max_count) {
    char full_path[MAX_PATH_LEN];
    if (strcmp(rel_path, "/") == 0 || strlen(rel_path) == 0) {
        snprintf(full_path, sizeof(full_path), "%s", CGROUP_ROOT);
    } else {
        const char *clean_rel = (rel_path[0] == '/') ? rel_path + 1 : rel_path;
        snprintf(full_path, sizeof(full_path), "%s/%s", CGROUP_ROOT, clean_rel);
    }

    DIR *dir = opendir(full_path);
    if (!dir) return 0;

    int count = 0;
    struct dirent *entry;
    while ((entry = readdir(dir)) != NULL && count < max_count) {
        if (entry->d_name[0] == '.') continue;

        char child_path[MAX_PATH_LEN];
        snprintf(child_path, sizeof(child_path), "%s/%s", full_path, entry->d_name);

        struct stat st;
        if (stat(child_path, &st) == 0 && S_ISDIR(st.st_mode)) {
            snprintf(subgroups[count], 256, "%s", entry->d_name);
            count++;
        }
    }
    closedir(dir);
    return count;
}
