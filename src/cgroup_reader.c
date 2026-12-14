#define _XOPEN_SOURCE 700
#include "cgroup_reader.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <inttypes.h>
#include <errno.h>
#include <unistd.h>
#include <dirent.h>
#include <sys/stat.h>

static char g_cgroup_root[MAX_PATH_LEN] = CGROUP_ROOT;

void set_cgroup_root(const char *root_path) {
    if (!root_path || root_path[0] == '\0') {
        return;
    }
    size_t len = strlen(root_path);
    if (len >= sizeof(g_cgroup_root)) {
        len = sizeof(g_cgroup_root) - 1;
    }
    memcpy(g_cgroup_root, root_path, len);
    g_cgroup_root[len] = '\0';

    while (len > 1 && g_cgroup_root[len - 1] == '/') {
        g_cgroup_root[--len] = '\0';
    }
}

const char *get_cgroup_root(void) {
    return g_cgroup_root;
}

static bool join_path(char *out, size_t out_size, const char *dir, const char *leaf) {
    size_t dlen = strlen(dir);
    size_t llen = strlen(leaf);
    bool need_sep = (dlen > 0 && dir[dlen - 1] != '/');
    size_t total = dlen + (need_sep ? 1U : 0U) + llen;
    if (total >= out_size) {
        return false;
    }
    memcpy(out, dir, dlen);
    size_t pos = dlen;
    if (need_sep) {
        out[pos++] = '/';
    }
    memcpy(out + pos, leaf, llen);
    out[pos + llen] = '\0';
    return true;
}

static bool has_dotdot_segment(const char *p) {
    const char *cur = p;
    while (*cur) {
        while (*cur == '/') {
            cur++;
        }
        const char *end = cur;
        while (*end && *end != '/') {
            end++;
        }
        if ((end - cur) == 2 && cur[0] == '.' && cur[1] == '.') {
            return true;
        }
        cur = end;
    }
    return false;
}

static int resolve_cgroup_dir(const char *rel_path,
                              char *out_full, size_t full_size,
                              char *out_name, size_t name_size,
                              char *err_buf, size_t err_size) {
    if (!rel_path) {
        snprintf(err_buf, err_size, "Invalid path: null cgroup path");
        return -EINVAL;
    }

    if (has_dotdot_segment(rel_path)) {
        snprintf(err_buf, err_size, "Invalid path: '..' traversal is not allowed");
        return -EINVAL;
    }

    const char *clean_rel = rel_path;
    while (*clean_rel == '/') {
        clean_rel++;
    }

    char candidate[MAX_PATH_LEN];
    char display_name[MAX_NAME_LEN];

    if (*clean_rel == '\0') {
        snprintf(candidate, sizeof(candidate), "%s", g_cgroup_root);
        snprintf(display_name, sizeof(display_name), "/");
    } else {
        if (!join_path(candidate, sizeof(candidate), g_cgroup_root, clean_rel)) {
            snprintf(err_buf, err_size, "Cgroup path exceeds maximum length");
            return -ENAMETOOLONG;
        }
        size_t clen = strlen(clean_rel);
        while (clen > 0 && clean_rel[clen - 1] == '/') {
            clen--;
        }
        if (clen + 1 >= sizeof(display_name)) {
            snprintf(err_buf, err_size, "Cgroup name exceeds maximum length");
            return -ENAMETOOLONG;
        }
        display_name[0] = '/';
        memcpy(display_name + 1, clean_rel, clen);
        display_name[clen + 1] = '\0';
    }

    char root_real[MAX_PATH_LEN];
    if (realpath(g_cgroup_root, root_real) == NULL) {
        snprintf(err_buf, err_size, "Cgroup root not accessible: %.*s", 400, g_cgroup_root);
        return -ENOENT;
    }

    char target_real[MAX_PATH_LEN];
    if (realpath(candidate, target_real) == NULL) {
        snprintf(err_buf, err_size, "Cgroup directory not found: %s", display_name);
        return -ENOENT;
    }

    size_t root_len = strlen(root_real);
    bool inside_root = false;
    if (strcmp(root_real, "/") == 0) {
        inside_root = (target_real[0] == '/');
    } else if (strncmp(target_real, root_real, root_len) == 0) {
        char next = target_real[root_len];
        inside_root = (next == '\0' || next == '/' || next == '\\');
    }

    if (!inside_root) {
        snprintf(err_buf, err_size, "Invalid path: target escapes cgroup root");
        return -EINVAL;
    }

    struct stat st;
    if (stat(target_real, &st) != 0 || !S_ISDIR(st.st_mode)) {
        snprintf(err_buf, err_size, "Cgroup directory not found: %s", display_name);
        return -ENOENT;
    }

    if (strlen(target_real) >= full_size) {
        snprintf(err_buf, err_size, "Resolved cgroup path exceeds buffer limit");
        return -ENAMETOOLONG;
    }
    snprintf(out_full, full_size, "%s", target_real);

    if (out_name && name_size > 0) {
        snprintf(out_name, name_size, "%.*s", (int)(name_size - 1), display_name);
    }
    return 0;
}

bool is_cgroup_v2_available(void) {
    char controllers_path[MAX_PATH_LEN];
    if (!join_path(controllers_path, sizeof(controllers_path), g_cgroup_root, "cgroup.controllers")) {
        return false;
    }
    return access(controllers_path, F_OK) == 0;
}

int resolve_pid_cgroup(long pid, char *out_rel_path, size_t out_size) {
    if (pid <= 0 || !out_rel_path || out_size == 0) {
        return -EINVAL;
    }

    char proc_path[128];
    snprintf(proc_path, sizeof(proc_path), "/proc/%ld/cgroup", pid);

    FILE *fp = fopen(proc_path, "r");
    if (!fp) {
        return -errno;
    }

    char line[MAX_PATH_LEN];
    int rc = -ENOTSUP;

    while (fgets(line, sizeof(line), fp) != NULL) {
        line[strcspn(line, "\r\n")] = '\0';
        if (strncmp(line, "0::", 3) == 0) {
            const char *cg_path = line + 3;
            if (cg_path[0] == '\0') {
                cg_path = "/";
            }
            if (strlen(cg_path) >= out_size) {
                rc = -ENAMETOOLONG;
            } else {
                snprintf(out_rel_path, out_size, "%s", cg_path);
                rc = 0;
            }
            break;
        }
    }

    fclose(fp);
    return rc;
}

static int read_first_line(const char *filepath, char *buf, size_t size) {
    FILE *fp = fopen(filepath, "r");
    if (!fp) {
        return -errno;
    }
    if (fgets(buf, (int)size, fp) == NULL) {
        int err = ferror(fp) ? -EIO : 0;
        if (err == 0 && size > 0) {
            buf[0] = '\0';
        }
        fclose(fp);
        return err;
    }
    fclose(fp);
    buf[strcspn(buf, "\r\n")] = '\0';
    return 0;
}

static int read_uint64_or_max(const char *filepath, uint64_t *val, bool *is_max) {
    char buf[64];
    FILE *fp = fopen(filepath, "r");
    if (!fp) {
        return -errno;
    }
    if (fgets(buf, sizeof(buf), fp) == NULL) {
        int err = ferror(fp) ? -EIO : -ENODATA;
        fclose(fp);
        return err;
    }
    fclose(fp);

    buf[strcspn(buf, "\r\n")] = '\0';

    if (strcmp(buf, "max") == 0) {
        if (is_max) {
            *is_max = true;
        }
        *val = 0;
        return 0;
    }

    if (is_max) {
        *is_max = false;
    }
    char *endptr = NULL;
    errno = 0;
    uint64_t parsed = strtoull(buf, &endptr, 10);
    if (errno != 0 || endptr == buf || (*endptr != '\0' && *endptr != ' ')) {
        return -EINVAL;
    }
    *val = parsed;
    return 0;
}

static int count_nonempty_lines(const char *filepath, uint64_t *out_count) {
    FILE *fp = fopen(filepath, "r");
    if (!fp) {
        return -errno;
    }
    uint64_t count = 0;
    char line[128];
    while (fgets(line, sizeof(line), fp) != NULL) {
        line[strcspn(line, "\r\n")] = '\0';
        if (line[0] != '\0') {
            count++;
        }
    }
    fclose(fp);
    *out_count = count;
    return 0;
}

static int parse_cpu_stat(const char *cg_dir, CgroupStats *stats) {
    char filepath[MAX_PATH_LEN];
    if (!join_path(filepath, sizeof(filepath), cg_dir, "cpu.stat")) {
        return -ENAMETOOLONG;
    }

    FILE *fp = fopen(filepath, "r");
    if (!fp) {
        return -errno;
    }

    char line[128];
    char key[64];
    uint64_t value = 0;

    while (fgets(line, sizeof(line), fp) != NULL) {
        if (sscanf(line, "%63s %" SCNu64, key, &value) == 2) {
            if (strcmp(key, "usage_usec") == 0) {
                stats->cpu_usage_usec = value;
            } else if (strcmp(key, "user_usec") == 0) {
                stats->cpu_user_usec = value;
            } else if (strcmp(key, "system_usec") == 0) {
                stats->cpu_system_usec = value;
            } else if (strcmp(key, "nr_periods") == 0) {
                stats->cpu_nr_periods = value;
            } else if (strcmp(key, "nr_throttled") == 0) {
                stats->cpu_nr_throttled = value;
            } else if (strcmp(key, "throttled_usec") == 0) {
                stats->cpu_throttled_usec = value;
            }
        }
    }
    fclose(fp);
    stats->cpu_available = true;
    return 0;
}

static void parse_cpu_max(const char *cg_dir, CgroupStats *stats) {
    stats->cpu_quota_unlimited = true;
    stats->cpu_quota_usec = 0;
    stats->cpu_period_usec = 100000;

    char filepath[MAX_PATH_LEN];
    if (!join_path(filepath, sizeof(filepath), cg_dir, "cpu.max")) {
        return;
    }

    char buf[128];
    if (read_first_line(filepath, buf, sizeof(buf)) != 0 || buf[0] == '\0') {
        return;
    }

    char quota_tok[64];
    uint64_t period = 100000;
    int matched = sscanf(buf, "%63s %" SCNu64, quota_tok, &period);
    if (matched >= 1) {
        if (matched == 2 && period > 0) {
            stats->cpu_period_usec = period;
        }
        if (strcmp(quota_tok, "max") == 0) {
            stats->cpu_quota_unlimited = true;
            stats->cpu_quota_usec = 0;
        } else {
            char *endptr = NULL;
            errno = 0;
            uint64_t q = strtoull(quota_tok, &endptr, 10);
            if (errno == 0 && endptr != quota_tok && *endptr == '\0') {
                stats->cpu_quota_unlimited = false;
                stats->cpu_quota_usec = q;
            }
        }
    }
}

static void parse_memory_details(const char *cg_dir, CgroupStats *stats) {
    char filepath[MAX_PATH_LEN];

    if (join_path(filepath, sizeof(filepath), cg_dir, "memory.stat")) {
        FILE *fp = fopen(filepath, "r");
        if (fp) {
            char line[128];
            char key[64];
            uint64_t value = 0;
            while (fgets(line, sizeof(line), fp) != NULL) {
                if (sscanf(line, "%63s %" SCNu64, key, &value) == 2) {
                    if (strcmp(key, "anon") == 0) {
                        stats->mem_anon = value;
                    } else if (strcmp(key, "file") == 0) {
                        stats->mem_file = value;
                    } else if (strcmp(key, "kernel") == 0) {
                        stats->mem_kernel = value;
                    }
                }
            }
            fclose(fp);
            stats->mem_stat_available = true;
        }
    }

    if (join_path(filepath, sizeof(filepath), cg_dir, "memory.swap.current")) {
        if (read_uint64_or_max(filepath, &stats->swap_current, NULL) == 0) {
            stats->swap_available = true;
        }
    }

    if (join_path(filepath, sizeof(filepath), cg_dir, "memory.events")) {
        FILE *fp = fopen(filepath, "r");
        if (fp) {
            char line[128];
            char key[64];
            uint64_t value = 0;
            while (fgets(line, sizeof(line), fp) != NULL) {
                if (sscanf(line, "%63s %" SCNu64, key, &value) == 2) {
                    if (strcmp(key, "oom") == 0) {
                        stats->mem_oom_count = value;
                    } else if (strcmp(key, "oom_kill") == 0) {
                        stats->mem_oom_kill_count = value;
                    }
                }
            }
            fclose(fp);
        }
    }
}

static bool parse_psi_file(const char *filepath, double *some10, double *full10) {
    FILE *fp = fopen(filepath, "r");
    if (!fp) {
        return false;
    }

    bool found = false;
    char line[256];
    double val = 0.0;

    while (fgets(line, sizeof(line), fp) != NULL) {
        if (some10 && sscanf(line, "some avg10=%lf", &val) == 1) {
            *some10 = val;
            found = true;
        } else if (full10 && sscanf(line, "full avg10=%lf", &val) == 1) {
            *full10 = val;
            found = true;
        }
    }

    fclose(fp);
    return found;
}

int read_cgroup_stats(const char *rel_path, CgroupStats *stats) {
    memset(stats, 0, sizeof(CgroupStats));
    stats->valid = false;
    stats->cpu_quota_unlimited = true;
    stats->mem_unlimited = true;
    stats->pids_unlimited = true;

    int rc = resolve_cgroup_dir(rel_path,
                                stats->path, sizeof(stats->path),
                                stats->name, sizeof(stats->name),
                                stats->error_msg, sizeof(stats->error_msg));
    if (rc != 0) {
        return rc;
    }

    char ctrl_path[MAX_PATH_LEN];
    if (join_path(ctrl_path, sizeof(ctrl_path), stats->path, "cgroup.controllers")) {
        if (read_first_line(ctrl_path, stats->controllers, sizeof(stats->controllers)) != 0) {
            stats->controllers[0] = '\0';
        }
    }

    parse_cpu_stat(stats->path, stats);
    parse_cpu_max(stats->path, stats);

    char mem_curr_path[MAX_PATH_LEN], mem_max_path[MAX_PATH_LEN];
    if (join_path(mem_curr_path, sizeof(mem_curr_path), stats->path, "memory.current") &&
        join_path(mem_max_path, sizeof(mem_max_path), stats->path, "memory.max")) {
        if (read_uint64_or_max(mem_curr_path, &stats->mem_current, NULL) == 0) {
            stats->mem_available = true;
            if (read_uint64_or_max(mem_max_path, &stats->mem_max, &stats->mem_unlimited) != 0) {
                stats->mem_unlimited = true;
            }
            if (!stats->mem_unlimited && stats->mem_max > 0) {
                stats->mem_percent = ((double)stats->mem_current / (double)stats->mem_max) * 100.0;
            }
        }
    }
    parse_memory_details(stats->path, stats);

    char pids_curr_path[MAX_PATH_LEN], pids_max_path[MAX_PATH_LEN];
    if (join_path(pids_curr_path, sizeof(pids_curr_path), stats->path, "pids.current") &&
        join_path(pids_max_path, sizeof(pids_max_path), stats->path, "pids.max")) {
        if (read_uint64_or_max(pids_curr_path, &stats->pids_current, NULL) == 0) {
            stats->pids_available = true;
            if (read_uint64_or_max(pids_max_path, &stats->pids_max, &stats->pids_unlimited) != 0) {
                stats->pids_unlimited = true;
            }
        }
    }

    if (!stats->pids_available) {
        char procs_path[MAX_PATH_LEN];
        if (join_path(procs_path, sizeof(procs_path), stats->path, "cgroup.procs")) {
            if (count_nonempty_lines(procs_path, &stats->pids_current) == 0) {
                stats->procs_fallback = true;
            }
        }
    }

    char cpu_psi_path[MAX_PATH_LEN], mem_psi_path[MAX_PATH_LEN];
    bool got_cpu_psi = false, got_mem_psi = false;
    if (join_path(cpu_psi_path, sizeof(cpu_psi_path), stats->path, "cpu.pressure")) {
        got_cpu_psi = parse_psi_file(cpu_psi_path, &stats->cpu_psi_some10, NULL);
    }
    if (join_path(mem_psi_path, sizeof(mem_psi_path), stats->path, "memory.pressure")) {
        got_mem_psi = parse_psi_file(mem_psi_path, &stats->mem_psi_some10, &stats->mem_psi_full10);
    }
    stats->psi_available = (got_cpu_psi || got_mem_psi);

    stats->valid = true;
    return 0;
}

void compute_cpu_percentage(const CgroupStats *prev, CgroupStats *curr, double elapsed_sec) {
    if (!prev || !curr || elapsed_sec <= 0.0 || !prev->cpu_available || !curr->cpu_available) {
        return;
    }
    if (curr->cpu_usage_usec >= prev->cpu_usage_usec) {
        double delta_usec = (double)(curr->cpu_usage_usec - prev->cpu_usage_usec);
        double elapsed_usec = elapsed_sec * 1000000.0;
        curr->cpu_percent = (delta_usec / elapsed_usec) * 100.0;
        curr->cpu_percent_valid = true;
    }
}

static int cmp_subgroup_name(const void *a, const void *b) {
    return strcmp((const char *)a, (const char *)b);
}

int list_sub_cgroups(const char *rel_path, char subgroups[][MAX_NAME_LEN], int max_count) {
    if (!subgroups || max_count <= 0) {
        return 0;
    }

    char full_path[MAX_PATH_LEN];
    char err_ignore[256];
    if (resolve_cgroup_dir(rel_path, full_path, sizeof(full_path), NULL, 0, err_ignore, sizeof(err_ignore)) != 0) {
        return 0;
    }

    DIR *dir = opendir(full_path);
    if (!dir) {
        return 0;
    }

    int count = 0;
    struct dirent *entry;
    while ((entry = readdir(dir)) != NULL && count < max_count) {
        if (entry->d_name[0] == '.') {
            continue;
        }

        char child_path[MAX_PATH_LEN];
        if (!join_path(child_path, sizeof(child_path), full_path, entry->d_name)) {
            continue;
        }

        struct stat st;
        if (stat(child_path, &st) == 0 && S_ISDIR(st.st_mode)) {
            snprintf(subgroups[count], MAX_NAME_LEN, "%.*s", MAX_NAME_LEN - 1, entry->d_name);
            count++;
        }
    }
    closedir(dir);

    if (count > 1) {
        qsort(subgroups, (size_t)count, MAX_NAME_LEN, cmp_subgroup_name);
    }
    return count;
}
