#ifndef CGROUP_READER_H
#define CGROUP_READER_H

#include <stddef.h>
#include <stdint.h>
#include <stdbool.h>

#ifndef CGROUP_ROOT
#define CGROUP_ROOT "/sys/fs/cgroup"
#endif

#define MAX_PATH_LEN 4096
#define MAX_NAME_LEN 256
#define MAX_SUBGROUPS 256

typedef struct {
    char path[MAX_PATH_LEN];
    char name[MAX_NAME_LEN];
    char controllers[MAX_NAME_LEN];

    // CPU stats (cpu.stat & cpu.max, in microseconds)
    bool cpu_available;
    uint64_t cpu_usage_usec;
    uint64_t cpu_user_usec;
    uint64_t cpu_system_usec;
    uint64_t cpu_nr_periods;
    uint64_t cpu_nr_throttled;
    uint64_t cpu_throttled_usec;
    bool cpu_quota_unlimited;
    uint64_t cpu_quota_usec;
    uint64_t cpu_period_usec;
    bool cpu_percent_valid;
    double cpu_percent;

    // Memory stats (memory.current, memory.max, memory.stat, memory.events)
    bool mem_available;
    uint64_t mem_current;
    uint64_t mem_max;
    bool mem_unlimited;
    double mem_percent;
    bool mem_stat_available;
    uint64_t mem_anon;
    uint64_t mem_file;
    uint64_t mem_kernel;
    bool swap_available;
    uint64_t swap_current;
    uint64_t mem_oom_count;
    uint64_t mem_oom_kill_count;

    // PIDs stats (pids.current, pids.max, with cgroup.procs fallback on root)
    bool pids_available;
    bool procs_fallback;
    uint64_t pids_current;
    uint64_t pids_max;
    bool pids_unlimited;

    // Pressure Stall Information (cpu.pressure & memory.pressure 10s averages)
    bool psi_available;
    double cpu_psi_some10;
    double mem_psi_some10;
    double mem_psi_full10;

    // Status
    bool valid;
    char error_msg[512];
} CgroupStats;

void set_cgroup_root(const char *root_path);
const char *get_cgroup_root(void);
bool is_cgroup_v2_available(void);

int resolve_pid_cgroup(long pid, char *out_rel_path, size_t out_size);
int read_cgroup_stats(const char *rel_path, CgroupStats *stats);
void compute_cpu_percentage(const CgroupStats *prev, CgroupStats *curr, double elapsed_sec);
int list_sub_cgroups(const char *rel_path, char subgroups[][MAX_NAME_LEN], int max_count);

void print_stats_table(const CgroupStats *stats, char subgroups[][MAX_NAME_LEN], int sub_count);
void print_stats_json(const CgroupStats *stats, char subgroups[][MAX_NAME_LEN], int sub_count);

#endif // CGROUP_READER_H
