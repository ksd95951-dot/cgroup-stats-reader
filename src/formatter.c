#include "cgroup_reader.h"
#include <stdio.h>
#include <inttypes.h>

static void format_bytes(uint64_t bytes, char *out, size_t size) {
    if (bytes < 1024ULL) {
        snprintf(out, size, "%" PRIu64 " B", bytes);
        return;
    }
    const char *units[] = {"B", "KiB", "MiB", "GiB", "TiB"};
    int i = 0;
    double val = (double)bytes;
    while (val >= 1024.0 && i < 4) {
        val /= 1024.0;
        i++;
    }
    snprintf(out, size, "%.2f %s", val, units[i]);
}

static void format_duration_usec(uint64_t usec, char *out, size_t size) {
    double total_sec = (double)usec / 1000000.0;
    if (total_sec < 60.0) {
        snprintf(out, size, "%.2fs", total_sec);
    } else if (total_sec < 3600.0) {
        uint64_t mins = (uint64_t)(total_sec / 60.0);
        double secs = total_sec - ((double)mins * 60.0);
        snprintf(out, size, "%" PRIu64 "m %05.2fs", mins, secs);
    } else {
        uint64_t total_int = usec / 1000000ULL;
        uint64_t hours = total_int / 3600ULL;
        uint64_t mins = (total_int % 3600ULL) / 60ULL;
        uint64_t secs = total_int % 60ULL;
        snprintf(out, size, "%" PRIu64 "h %02" PRIu64 "m %02" PRIu64 "s", hours, mins, secs);
    }
}

static void print_json_escaped(const char *s) {
    putchar('"');
    if (s) {
        for (; *s != '\0'; s++) {
            unsigned char c = (unsigned char)*s;
            switch (c) {
                case '"':  fputs("\\\"", stdout); break;
                case '\\': fputs("\\\\", stdout); break;
                case '\b': fputs("\\b", stdout);  break;
                case '\f': fputs("\\f", stdout);  break;
                case '\n': fputs("\\n", stdout);  break;
                case '\r': fputs("\\r", stdout);  break;
                case '\t': fputs("\\t", stdout);  break;
                default:
                    if (c < 0x20) {
                        printf("\\u%04x", (unsigned int)c);
                    } else {
                        putchar((int)c);
                    }
                    break;
            }
        }
    }
    putchar('"');
}

void print_stats_table(const CgroupStats *stats, char subgroups[][MAX_NAME_LEN], int sub_count) {
    if (!stats->valid) {
        fprintf(stderr, "[ERROR] %s\n", stats->error_msg);
        return;
    }

    printf("\n================================================================\n");
    printf("  CGROUP v2 RESOURCE MONITOR : %s\n", stats->name);
    printf("  Active Controllers         : %s\n",
           (stats->controllers[0] != '\0') ? stats->controllers : "(none delegated)");
    printf("================================================================\n");

    // CPU Section
    if (stats->cpu_available) {
        char dur_str[32];
        format_duration_usec(stats->cpu_usage_usec, dur_str, sizeof(dur_str));
        printf("  [CPU]      Total Usage  : %s (%" PRIu64 " usec)", dur_str, stats->cpu_usage_usec);
        if (stats->cpu_percent_valid) {
            printf(" | Live: %.2f%%", stats->cpu_percent);
        }
        printf("\n");
        printf("             User / Sys   : %" PRIu64 " usec / %" PRIu64 " usec\n",
               stats->cpu_user_usec, stats->cpu_system_usec);

        if (stats->cpu_quota_unlimited) {
            printf("             Quota        : Unlimited");
        } else {
            double cores = (stats->cpu_period_usec > 0)
                         ? ((double)stats->cpu_quota_usec / (double)stats->cpu_period_usec)
                         : 0.0;
            printf("             Quota        : %.2f cores (%" PRIu64 " / %" PRIu64 " usec)",
                   cores, stats->cpu_quota_usec, stats->cpu_period_usec);
        }
        if (!stats->cpu_quota_unlimited || stats->cpu_nr_throttled > 0) {
            printf(" | Throttled: %" PRIu64 "x (%" PRIu64 " usec)",
                   stats->cpu_nr_throttled, stats->cpu_throttled_usec);
        }
        printf("\n");
    } else {
        printf("  [CPU]      Status       : N/A (cpu.stat not exposed)\n");
    }

    printf("----------------------------------------------------------------\n");

    // Memory Section
    if (stats->mem_available) {
        char mem_curr_str[32], mem_max_str[32];
        format_bytes(stats->mem_current, mem_curr_str, sizeof(mem_curr_str));
        if (stats->mem_unlimited) {
            snprintf(mem_max_str, sizeof(mem_max_str), "Unlimited");
        } else {
            format_bytes(stats->mem_max, mem_max_str, sizeof(mem_max_str));
        }

        printf("  [MEMORY]   Current      : %s (%" PRIu64 " bytes)\n", mem_curr_str, stats->mem_current);
        printf("             Limit (Max)  : %s", mem_max_str);
        if (!stats->mem_unlimited) {
            printf(" (%.1f%% used)", stats->mem_percent);
        }
        printf("\n");
    } else {
        printf("  [MEMORY]   Current      : N/A (not exposed on root / controller inactive)\n");
    }

    if (stats->mem_stat_available) {
        char anon_str[32], file_str[32], kern_str[32];
        format_bytes(stats->mem_anon, anon_str, sizeof(anon_str));
        format_bytes(stats->mem_file, file_str, sizeof(file_str));
        format_bytes(stats->mem_kernel, kern_str, sizeof(kern_str));
        printf("             Breakdown    : Anon %s | File %s | Kernel %s\n",
               anon_str, file_str, kern_str);
    }

    if (stats->swap_available || stats->mem_oom_kill_count > 0 || stats->mem_oom_count > 0) {
        char swap_str[32];
        if (stats->swap_available) {
            format_bytes(stats->swap_current, swap_str, sizeof(swap_str));
        } else {
            snprintf(swap_str, sizeof(swap_str), "N/A");
        }
        printf("             Swap / OOM   : Swap %s | OOM Events: %" PRIu64 " (Kills: %" PRIu64 ")\n",
               swap_str, stats->mem_oom_count, stats->mem_oom_kill_count);
    }

    printf("----------------------------------------------------------------\n");

    // PIDs Section
    if (stats->pids_available) {
        printf("  [PIDS]     Active       : %" PRIu64, stats->pids_current);
        if (stats->pids_unlimited) {
            printf(" / Unlimited\n");
        } else {
            printf(" / %" PRIu64 "\n", stats->pids_max);
        }
    } else if (stats->procs_fallback) {
        printf("  [PIDS]     Root Tasks   : %" PRIu64 " (via cgroup.procs; pids.* N/A on root)\n",
               stats->pids_current);
    } else {
        printf("  [PIDS]     Active       : N/A (pids controller inactive)\n");
    }

    // PSI Pressure Section
    if (stats->psi_available) {
        printf("----------------------------------------------------------------\n");
        printf("  [PRESSURE] 10s Stall Avg: CPU %.2f%% | Mem some %.2f%%, full %.2f%%\n",
               stats->cpu_psi_some10, stats->mem_psi_some10, stats->mem_psi_full10);
    }

    printf("================================================================\n");

    if (sub_count > 0) {
        printf("  Sub-cgroups (%d):\n", sub_count);
        for (int i = 0; i < sub_count; i++) {
            printf("    - %s\n", subgroups[i]);
        }
        printf("================================================================\n");
    }
}

void print_stats_json(const CgroupStats *stats, char subgroups[][MAX_NAME_LEN], int sub_count) {
    if (!stats->valid) {
        fputs("{\"valid\": false, \"error\": ", stdout);
        print_json_escaped(stats->error_msg);
        fputs("}\n", stdout);
        return;
    }

    fputs("{\"valid\": true, \"name\": ", stdout);
    print_json_escaped(stats->name);
    fputs(", \"controllers\": ", stdout);
    print_json_escaped(stats->controllers);

    printf(", \"cpu\": {"
           "\"available\": %s, "
           "\"usage_usec\": %" PRIu64 ", "
           "\"user_usec\": %" PRIu64 ", "
           "\"system_usec\": %" PRIu64 ", "
           "\"nr_periods\": %" PRIu64 ", "
           "\"nr_throttled\": %" PRIu64 ", "
           "\"throttled_usec\": %" PRIu64 ", "
           "\"quota_unlimited\": %s, "
           "\"quota_usec\": %" PRIu64 ", "
           "\"period_usec\": %" PRIu64 ", "
           "\"percent_valid\": %s, "
           "\"percent\": %.2f"
           "}",
           stats->cpu_available ? "true" : "false",
           stats->cpu_usage_usec,
           stats->cpu_user_usec,
           stats->cpu_system_usec,
           stats->cpu_nr_periods,
           stats->cpu_nr_throttled,
           stats->cpu_throttled_usec,
           stats->cpu_quota_unlimited ? "true" : "false",
           stats->cpu_quota_usec,
           stats->cpu_period_usec,
           stats->cpu_percent_valid ? "true" : "false",
           stats->cpu_percent);

    printf(", \"memory\": {"
           "\"available\": %s, "
           "\"current_bytes\": %" PRIu64 ", "
           "\"max_bytes\": %" PRIu64 ", "
           "\"unlimited\": %s, "
           "\"percent\": %.2f, "
           "\"stat_available\": %s, "
           "\"anon_bytes\": %" PRIu64 ", "
           "\"file_bytes\": %" PRIu64 ", "
           "\"kernel_bytes\": %" PRIu64 ", "
           "\"swap_available\": %s, "
           "\"swap_bytes\": %" PRIu64 ", "
           "\"oom_events\": %" PRIu64 ", "
           "\"oom_kills\": %" PRIu64
           "}",
           stats->mem_available ? "true" : "false",
           stats->mem_current,
           stats->mem_max,
           stats->mem_unlimited ? "true" : "false",
           stats->mem_percent,
           stats->mem_stat_available ? "true" : "false",
           stats->mem_anon,
           stats->mem_file,
           stats->mem_kernel,
           stats->swap_available ? "true" : "false",
           stats->swap_current,
           stats->mem_oom_count,
           stats->mem_oom_kill_count);

    printf(", \"pids\": {"
           "\"available\": %s, "
           "\"procs_fallback\": %s, "
           "\"current\": %" PRIu64 ", "
           "\"max\": %" PRIu64 ", "
           "\"unlimited\": %s"
           "}",
           stats->pids_available ? "true" : "false",
           stats->procs_fallback ? "true" : "false",
           stats->pids_current,
           stats->pids_max,
           stats->pids_unlimited ? "true" : "false");

    printf(", \"pressure\": {"
           "\"available\": %s, "
           "\"cpu_some_avg10\": %.2f, "
           "\"mem_some_avg10\": %.2f, "
           "\"mem_full_avg10\": %.2f"
           "}",
           stats->psi_available ? "true" : "false",
           stats->cpu_psi_some10,
           stats->mem_psi_some10,
           stats->mem_psi_full10);

    fputs(", \"subgroups\": [", stdout);
    for (int i = 0; i < sub_count; i++) {
        if (i > 0) {
            fputs(", ", stdout);
        }
        print_json_escaped(subgroups[i]);
    }
    fputs("]}\n", stdout);
}
