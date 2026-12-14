#include "cgroup_reader.h"
#include <stdio.h>

static void format_bytes(uint64_t bytes, char *out, size_t size) {
    const char *units[] = {"B", "KB", "MB", "GB", "TB"};
    int i = 0;
    double val = (double)bytes;
    while (val >= 1024.0 && i < 4) {
        val /= 1024.0;
        i++;
    }
    snprintf(out, size, "%.2f %s", val, units[i]);
}

void print_stats_table(const CgroupStats *stats, char subgroups[][256], int sub_count) {
    if (!stats->valid) {
        fprintf(stderr, "[ERROR] %s\n", stats->error_msg);
        return;
    }

    char mem_curr_str[32], mem_max_str[32];
    format_bytes(stats->mem_current, mem_curr_str, sizeof(mem_curr_str));
    if (stats->mem_unlimited) {
        snprintf(mem_max_str, sizeof(mem_max_str), "Unlimited");
    } else {
        format_bytes(stats->mem_max, mem_max_str, sizeof(mem_max_str));
    }

    printf("\n============================================================\n");
    printf("  CGROUP v2 RESOURCE MONITOR : %s\n", stats->name);
    printf("============================================================\n");
    printf("  [CPU]    Total Usage : %lu usec (%.2f%%)\n", stats->cpu_usage_usec, stats->cpu_percent);
    printf("           User / Sys  : %lu usec / %lu usec\n", stats->cpu_user_usec, stats->cpu_system_usec);
    printf("------------------------------------------------------------\n");
    printf("  [MEMORY] Current     : %s (%lu bytes)\n", mem_curr_str, stats->mem_current);
    printf("           Limit (Max) : %s", mem_max_str);
    if (!stats->mem_unlimited) printf(" (%.1f%% used)", stats->mem_percent);
    printf("\n");
    printf("------------------------------------------------------------\n");
    printf("  [PIDS]   Active      : %lu", stats->pids_current);
    if (stats->pids_unlimited) {
        printf(" / Unlimited\n");
    } else {
        printf(" / %lu\n", stats->pids_max);
    }
    printf("============================================================\n");

    if (sub_count > 0) {
        printf("  Sub-cgroups (%d):\n", sub_count);
        for (int i = 0; i < sub_count; i++) {
            printf("    - %s\n", subgroups[i]);
        }
        printf("============================================================\n");
    }
}

void print_stats_json(const CgroupStats *stats, char subgroups[][256], int sub_count) {
    if (!stats->valid) {
        printf("{\"valid\": false, \"error\": \"%s\"}\n", stats->error_msg);
        return;
    }

    printf("{");
    printf("\"valid\": true, ");
    printf("\"name\": \"%s\", ", stats->name);
    printf("\"cpu\": {");
    printf("\"usage_usec\": %lu, ", stats->cpu_usage_usec);
    printf("\"user_usec\": %lu, ", stats->cpu_user_usec);
    printf("\"system_usec\": %lu, ", stats->cpu_system_usec);
    printf("\"percent\": %.2f", stats->cpu_percent);
    printf("}, ");
    printf("\"memory\": {");
    printf("\"current_bytes\": %lu, ", stats->mem_current);
    printf("\"max_bytes\": %lu, ", stats->mem_max);
    printf("\"unlimited\": %s, ", stats->mem_unlimited ? "true" : "false");
    printf("\"percent\": %.2f", stats->mem_percent);
    printf("}, ");
    printf("\"pids\": {");
    printf("\"current\": %lu, ", stats->pids_current);
    printf("\"max\": %lu, ", stats->pids_max);
    printf("\"unlimited\": %s", stats->pids_unlimited ? "true" : "false");
    printf("}, ");
    printf("\"subgroups\": [");
    for (int i = 0; i < sub_count; i++) {
        printf("\"%s\"%s", subgroups[i], (i < sub_count - 1) ? ", " : "");
    }
    printf("]");
    printf("}\n");
}
