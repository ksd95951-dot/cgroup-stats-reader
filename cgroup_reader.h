#ifndef CGROUP_READER_H
#define CGROUP_READER_H

#include <stdint.h>
#include <stdbool.h>

#define CGROUP_ROOT "/sys/fs/cgroup"
#define MAX_PATH_LEN 512
#define MAX_SUBGROUPS 256

typedef struct {
    char path[MAX_PATH_LEN];
    char name[256];
    
    // CPU stats (in microseconds)
    uint64_t cpu_usage_usec;
    uint64_t cpu_user_usec;
    uint64_t cpu_system_usec;
    double cpu_percent;

    // Memory stats (in bytes)
    uint64_t mem_current;
    uint64_t mem_max;
    bool mem_unlimited;
    double mem_percent;

    // PIDs stats
    uint64_t pids_current;
    uint64_t pids_max;
    bool pids_unlimited;

    // Status
    bool valid;
    char error_msg[256];
} CgroupStats;

bool is_cgroup_v2_available(void);
int read_cgroup_stats(const char *rel_path, CgroupStats *stats);
void compute_cpu_percentage(CgroupStats *prev, CgroupStats *curr, double elapsed_sec);
int list_sub_cgroups(const char *rel_path, char subgroups[][256], int max_count);

void print_stats_table(const CgroupStats *stats, char subgroups[][256], int sub_count);
void print_stats_json(const CgroupStats *stats, char subgroups[][256], int sub_count);

#endif // CGROUP_READER_H
