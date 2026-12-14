#define _XOPEN_SOURCE 700
#include "cgroup_reader.h"
#include <dirent.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define CHECK(cond)                                                                     \
    do {                                                                                \
        if (!(cond)) {                                                                  \
            fprintf(stderr, "[FAIL] %s:%d: %s\n", __FILE__, __LINE__, #cond);           \
            exit(EXIT_FAILURE);                                                         \
        }                                                                               \
    } while (0)

static void write_text_file(const char *dir, const char *filename, const char *content) {
    char full[MAX_PATH_LEN];
    int n = snprintf(full, sizeof(full), "%s/%s", dir, filename);
    CHECK(n > 0 && (size_t)n < sizeof(full));
    FILE *fp = fopen(full, "w");
    CHECK(fp != NULL);
    CHECK(fputs(content, fp) >= 0);
    fclose(fp);
}

static void make_subdir(const char *parent, const char *name, char *out, size_t out_size) {
    int n = snprintf(out, out_size, "%s/%s", parent, name);
    CHECK(n > 0 && (size_t)n < out_size);
    CHECK(mkdir(out, 0755) == 0);
}

static void remove_dir_tree(const char *path) {
    DIR *dir = opendir(path);
    if (!dir) {
        return;
    }
    struct dirent *entry;
    while ((entry = readdir(dir)) != NULL) {
        if (strcmp(entry->d_name, ".") == 0 || strcmp(entry->d_name, "..") == 0) {
            continue;
        }
        char child[MAX_PATH_LEN];
        int n = snprintf(child, sizeof(child), "%s/%s", path, entry->d_name);
        if (n <= 0 || (size_t)n >= sizeof(child)) {
            continue;
        }
        struct stat st;
        if (stat(child, &st) == 0 && S_ISDIR(st.st_mode)) {
            remove_dir_tree(child);
        } else {
            unlink(child);
        }
    }
    closedir(dir);
    rmdir(path);
}

static bool approx_equal(double a, double b) {
    double diff = (a > b) ? (a - b) : (b - a);
    return diff < 0.01;
}

static void test_cpu_percentage_math(void) {
    CgroupStats prev, curr;
    memset(&prev, 0, sizeof(prev));
    memset(&curr, 0, sizeof(curr));

    prev.cpu_available = true;
    curr.cpu_available = true;

    // 500,000 usec (0.5s) CPU time over 1.0s wall time => 50.0%
    prev.cpu_usage_usec = 1000000ULL;
    curr.cpu_usage_usec = 1500000ULL;
    compute_cpu_percentage(&prev, &curr, 1.0);
    CHECK(curr.cpu_percent_valid == true);
    CHECK(approx_equal(curr.cpu_percent, 50.0));

    // Multi-core workload: 2,000,000 usec (2.0s) over 1.0s wall time => 200.0%
    curr.cpu_percent_valid = false;
    curr.cpu_percent = 0.0;
    prev.cpu_usage_usec = 1000000ULL;
    curr.cpu_usage_usec = 3000000ULL;
    compute_cpu_percentage(&prev, &curr, 1.0);
    CHECK(curr.cpu_percent_valid == true);
    CHECK(approx_equal(curr.cpu_percent, 200.0));

    // Zero elapsed time guard: must not divide by zero
    curr.cpu_percent_valid = false;
    curr.cpu_percent = 0.0;
    compute_cpu_percentage(&prev, &curr, 0.0);
    CHECK(curr.cpu_percent_valid == false);

    printf("[PASS] Unit Test 1: CPU delta percentage math & zero-elapsed guard\n");
}

static void test_root_cgroup_fallbacks(const char *mock_root) {
    set_cgroup_root(mock_root);
    CHECK(is_cgroup_v2_available() == true);

    CgroupStats stats;
    int rc = read_cgroup_stats("/", &stats);
    CHECK(rc == 0);
    CHECK(stats.valid == true);
    CHECK(strcmp(stats.name, "/") == 0);
    CHECK(strcmp(stats.controllers, "cpu memory io pids") == 0);

    // Root cgroup has no memory.current or pids.current; must not report 0 B limit
    CHECK(stats.mem_available == false);
    CHECK(stats.mem_unlimited == true);
    CHECK(stats.pids_available == false);
    CHECK(stats.procs_fallback == true);
    CHECK(stats.pids_current == 3ULL);

    printf("[PASS] Unit Test 2: Root cgroup (/) missing-controller handling & cgroup.procs fallback\n");
}

static void test_bounded_cgroup_metrics(const char *mock_root) {
    set_cgroup_root(mock_root);

    CgroupStats stats;
    int rc = read_cgroup_stats("/bounded.slice", &stats);
    CHECK(rc == 0);
    CHECK(stats.valid == true);

    // CPU & quota/throttling
    CHECK(stats.cpu_available == true);
    CHECK(stats.cpu_usage_usec == 65432100ULL);
    CHECK(stats.cpu_user_usec == 50000000ULL);
    CHECK(stats.cpu_system_usec == 15432100ULL);
    CHECK(stats.cpu_quota_unlimited == false);
    CHECK(stats.cpu_quota_usec == 200000ULL);
    CHECK(stats.cpu_period_usec == 100000ULL);
    CHECK(stats.cpu_nr_throttled == 7ULL);
    CHECK(stats.cpu_throttled_usec == 350000ULL);

    // Memory & breakdown (50 MiB / 100 MiB = 50.0%)
    CHECK(stats.mem_available == true);
    CHECK(stats.mem_unlimited == false);
    CHECK(stats.mem_current == 52428800ULL);
    CHECK(stats.mem_max == 104857600ULL);
    CHECK(approx_equal(stats.mem_percent, 50.0));
    CHECK(stats.mem_stat_available == true);
    CHECK(stats.mem_anon == 31457280ULL);
    CHECK(stats.mem_file == 16777216ULL);
    CHECK(stats.mem_kernel == 4194304ULL);
    CHECK(stats.swap_available == true);
    CHECK(stats.swap_current == 4194304ULL);
    CHECK(stats.mem_oom_count == 2ULL);
    CHECK(stats.mem_oom_kill_count == 2ULL);

    // PIDs (12 / 64)
    CHECK(stats.pids_available == true);
    CHECK(stats.pids_unlimited == false);
    CHECK(stats.pids_current == 12ULL);
    CHECK(stats.pids_max == 64ULL);

    // PSI Pressure
    CHECK(stats.psi_available == true);
    CHECK(approx_equal(stats.cpu_psi_some10, 1.25));
    CHECK(approx_equal(stats.mem_psi_some10, 0.75));
    CHECK(approx_equal(stats.mem_psi_full10, 0.25));

    printf("[PASS] Unit Test 3: Bounded CPU quota, memory %%, breakdown, OOM & PSI parsing\n");
}

static void test_unlimited_max_sentinel(const char *mock_root) {
    set_cgroup_root(mock_root);

    CgroupStats stats;
    int rc = read_cgroup_stats("/unlimited.slice", &stats);
    CHECK(rc == 0);
    CHECK(stats.valid == true);
    CHECK(stats.cpu_quota_unlimited == true);
    CHECK(stats.mem_available == true);
    CHECK(stats.mem_unlimited == true);
    CHECK(approx_equal(stats.mem_percent, 0.0));
    CHECK(stats.pids_available == true);
    CHECK(stats.pids_unlimited == true);

    printf("[PASS] Unit Test 4: 'max' unlimited sentinel parsing for CPU, Memory & PIDs\n");
}

static void test_subgroups_sorting_and_double_dots(const char *mock_root) {
    set_cgroup_root(mock_root);

    char subs[MAX_SUBGROUPS][MAX_NAME_LEN];
    int count = list_sub_cgroups("/", subs, MAX_SUBGROUPS);
    CHECK(count == 3);
    CHECK(strcmp(subs[0], "bounded.slice") == 0);
    CHECK(strcmp(subs[1], "unlimited.slice") == 0);
    CHECK(strcmp(subs[2], "worker..v2.scope") == 0);

    // Valid directory containing '..' as part of its name must succeed
    CgroupStats stats;
    CHECK(read_cgroup_stats("/worker..v2.scope", &stats) == 0);

    printf("[PASS] Unit Test 5: Sub-cgroup discovery, alphabetical sorting & valid '..' names\n");
}

static void test_security_and_missing_paths(const char *mock_root) {
    set_cgroup_root(mock_root);

    CgroupStats stats;
    char subs[MAX_SUBGROUPS][MAX_NAME_LEN];

    CHECK(read_cgroup_stats("/../../etc", &stats) == -EINVAL);
    CHECK(stats.valid == false);
    CHECK(list_sub_cgroups("/../../etc", subs, MAX_SUBGROUPS) == 0);

    CHECK(read_cgroup_stats("/non_existent_slice_999", &stats) == -ENOENT);
    CHECK(stats.valid == false);

    printf("[PASS] Unit Test 6: Path traversal ('..') blocking & missing cgroup error codes\n");
}

int main(void) {
    printf("==================================================\n");
    printf("  Cgroup v2 Stats Reader - C11 Unit Test Suite\n");
    printf("==================================================\n");

    char tmpl[] = "/tmp/cgv2_unit_XXXXXX";
    char *mock_root = mkdtemp(tmpl);
    CHECK(mock_root != NULL);

    // Setup mock root (/)
    write_text_file(mock_root, "cgroup.controllers", "cpu memory io pids\n");
    write_text_file(mock_root, "cgroup.procs", "1\n2\n42\n");
    write_text_file(mock_root, "cpu.stat", "usage_usec 12000000\nuser_usec 8000000\nsystem_usec 4000000\n");

    // Setup /bounded.slice
    char bounded_dir[MAX_PATH_LEN];
    make_subdir(mock_root, "bounded.slice", bounded_dir, sizeof(bounded_dir));
    write_text_file(bounded_dir, "cgroup.controllers", "cpu memory pids\n");
    write_text_file(bounded_dir, "cpu.max", "200000 100000\n");
    write_text_file(bounded_dir, "cpu.stat",
                    "usage_usec 65432100\nuser_usec 50000000\nsystem_usec 15432100\n"
                    "nr_periods 400\nnr_throttled 7\nthrottled_usec 350000\n");
    write_text_file(bounded_dir, "memory.current", "52428800\n");
    write_text_file(bounded_dir, "memory.max", "104857600\n");
    write_text_file(bounded_dir, "memory.swap.current", "4194304\n");
    write_text_file(bounded_dir, "memory.stat", "anon 31457280\nfile 16777216\nkernel 4194304\n");
    write_text_file(bounded_dir, "memory.events", "oom 2\noom_kill 2\n");
    write_text_file(bounded_dir, "pids.current", "12\n");
    write_text_file(bounded_dir, "pids.max", "64\n");
    write_text_file(bounded_dir, "cpu.pressure", "some avg10=1.25 avg60=0.50 avg300=0.10 total=1000\n");
    write_text_file(bounded_dir, "memory.pressure",
                    "some avg10=0.75 avg60=0.20 avg300=0.05 total=500\n"
                    "full avg10=0.25 avg60=0.10 avg300=0.00 total=200\n");

    // Setup /unlimited.slice
    char unlim_dir[MAX_PATH_LEN];
    make_subdir(mock_root, "unlimited.slice", unlim_dir, sizeof(unlim_dir));
    write_text_file(unlim_dir, "cpu.max", "max 100000\n");
    write_text_file(unlim_dir, "memory.current", "8192\n");
    write_text_file(unlim_dir, "memory.max", "max\n");
    write_text_file(unlim_dir, "pids.current", "4\n");
    write_text_file(unlim_dir, "pids.max", "max\n");

    // Setup /worker..v2.scope
    char dots_dir[MAX_PATH_LEN];
    make_subdir(mock_root, "worker..v2.scope", dots_dir, sizeof(dots_dir));
    write_text_file(dots_dir, "cgroup.controllers", "\n");

    test_cpu_percentage_math();
    test_root_cgroup_fallbacks(mock_root);
    test_bounded_cgroup_metrics(mock_root);
    test_unlimited_max_sentinel(mock_root);
    test_subgroups_sorting_and_double_dots(mock_root);
    test_security_and_missing_paths(mock_root);

    remove_dir_tree(mock_root);

    printf("==================================================\n");
    printf("  All 6 C11 Unit Test Groups Passed!\n");
    printf("==================================================\n");
    return EXIT_SUCCESS;
}
