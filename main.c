#define _POSIX_C_SOURCE 200809L
#include "cgroup_reader.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <signal.h>

static volatile sig_atomic_t keep_running = 1;

static void handle_sigint(int sig) {
    (void)sig;
    keep_running = 0;
}

static void print_usage(const char *prog) {
    printf("Usage: %s [OPTIONS]\n", prog);
    printf("Options:\n");
    printf("  -p <path>      Relative cgroup path (default: /)\n");
    printf("  -w <seconds>   Watch mode interval in seconds (0 = run once)\n");
    printf("  -j             Output in JSON format (for GUI integration)\n");
    printf("  -h             Show this help message\n");
}

int main(int argc, char *argv[]) {
    const char *target_path = "/";
    int watch_interval = 0;
    bool json_mode = false;

    int opt;
    while ((opt = getopt(argc, argv, "p:w:jh")) != -1) {
        switch (opt) {
            case 'p':
                target_path = optarg;
                break;
            case 'w':
                watch_interval = atoi(optarg);
                if (watch_interval < 0) {
                    fprintf(stderr, "Error: Watch interval must be >= 0\n");
                    return EXIT_FAILURE;
                }
                break;
            case 'j':
                json_mode = true;
                break;
            case 'h':
                print_usage(argv[0]);
                return EXIT_SUCCESS;
            default:
                print_usage(argv[0]);
                return EXIT_FAILURE;
        }
    }

    if (!is_cgroup_v2_available()) {
        if (json_mode) {
            printf("{\"valid\": false, \"error\": \"cgroup v2 is not mounted at /sys/fs/cgroup\"}\n");
        } else {
            fprintf(stderr, "[FATAL] cgroup v2 hierarchy not found at %s\n", CGROUP_ROOT);
        }
        return EXIT_FAILURE;
    }

    signal(SIGINT, handle_sigint);
    signal(SIGTERM, handle_sigint);

    CgroupStats prev_stats, curr_stats;
    char subgroups[MAX_SUBGROUPS][256];
    bool has_prev = false;

    do {
        int res = read_cgroup_stats(target_path, &curr_stats);
        int sub_count = list_sub_cgroups(target_path, subgroups, MAX_SUBGROUPS);

        if (res == 0 && has_prev && watch_interval > 0) {
            compute_cpu_percentage(&prev_stats, &curr_stats, (double)watch_interval);
        }

        if (json_mode) {
            print_stats_json(&curr_stats, subgroups, sub_count);
            fflush(stdout);
        } else {
            if (watch_interval > 0) {
                printf("\033[2J\033[H");
            }
            print_stats_table(&curr_stats, subgroups, sub_count);
        }

        if (res != 0 && watch_interval == 0) {
            return EXIT_FAILURE;
        }

        prev_stats = curr_stats;
        has_prev = (res == 0);

        if (watch_interval > 0 && keep_running) {
            sleep((unsigned int)watch_interval);
        }
    } while (watch_interval > 0 && keep_running);

    return EXIT_SUCCESS;
}
