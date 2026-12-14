#define _XOPEN_SOURCE 700
#include "cgroup_reader.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <unistd.h>
#include <signal.h>
#include <time.h>

static volatile sig_atomic_t keep_running = 1;

static void handle_signal(int sig) {
    (void)sig;
    keep_running = 0;
}

static double timespec_diff_sec(const struct timespec *start, const struct timespec *end) {
    return (double)(end->tv_sec - start->tv_sec) +
           (double)(end->tv_nsec - start->tv_nsec) / 1000000000.0;
}

static void sleep_seconds(double seconds) {
    if (seconds <= 0.0) {
        return;
    }
    time_t sec = (time_t)seconds;
    long nsec = (long)((seconds - (double)sec) * 1000000000.0);
    if (nsec < 0) {
        nsec = 0;
    } else if (nsec >= 1000000000L) {
        sec += 1;
        nsec -= 1000000000L;
    }
    struct timespec req = {sec, nsec};
    nanosleep(&req, NULL);
}

static void print_usage(const char *prog) {
    printf("Usage: %s [OPTIONS]\n", prog);
    printf("Options:\n");
    printf("  -p <path>      Relative cgroup path (default: /)\n");
    printf("  -P <pid>       Inspect cgroup belonging to process <pid>\n");
    printf("  -r <dir>       Cgroup v2 mount root (default: /sys/fs/cgroup or $CGROUP_ROOT)\n");
    printf("  -w <seconds>   Watch mode interval in seconds, supports decimals (0 = run once)\n");
    printf("  -j             Output in JSON format (for scripts & GUI integration)\n");
    printf("  -h             Show this help message\n");
}

int main(int argc, char *argv[]) {
    const char *env_root = getenv("CGROUP_ROOT");
    if (env_root && env_root[0] != '\0') {
        set_cgroup_root(env_root);
    }

    const char *target_path = "/";
    char pid_cgroup_buf[MAX_PATH_LEN];
    long target_pid = 0;
    double watch_interval = 0.0;
    bool json_mode = false;

    int opt;
    while ((opt = getopt(argc, argv, "p:P:r:w:jh")) != -1) {
        switch (opt) {
            case 'p':
                target_path = optarg;
                break;
            case 'P': {
                char *endptr = NULL;
                errno = 0;
                target_pid = strtol(optarg, &endptr, 10);
                if (errno != 0 || endptr == optarg || *endptr != '\0' || target_pid <= 0) {
                    fprintf(stderr, "Error: Invalid PID '%s'\n", optarg);
                    return EXIT_FAILURE;
                }
                break;
            }
            case 'r':
                if (optarg[0] == '\0') {
                    fprintf(stderr, "Error: Cgroup root directory cannot be empty\n");
                    return EXIT_FAILURE;
                }
                set_cgroup_root(optarg);
                break;
            case 'w': {
                char *endptr = NULL;
                errno = 0;
                watch_interval = strtod(optarg, &endptr);
                if (errno != 0 || endptr == optarg || *endptr != '\0' || watch_interval < 0.0) {
                    fprintf(stderr, "Error: Watch interval must be a number >= 0\n");
                    return EXIT_FAILURE;
                }
                break;
            }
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

    if (optind < argc) {
        fprintf(stderr, "Error: Unexpected argument '%s'\n", argv[optind]);
        print_usage(argv[0]);
        return EXIT_FAILURE;
    }

    if (!is_cgroup_v2_available()) {
        if (json_mode) {
            CgroupStats err_stats;
            memset(&err_stats, 0, sizeof(err_stats));
            snprintf(err_stats.error_msg, sizeof(err_stats.error_msg),
                     "cgroup v2 hierarchy not found at %.*s", 400, get_cgroup_root());
            print_stats_json(&err_stats, NULL, 0);
        } else {
            fprintf(stderr, "[FATAL] cgroup v2 hierarchy not found at %s\n", get_cgroup_root());
        }
        return EXIT_FAILURE;
    }

    if (target_pid > 0) {
        int prc = resolve_pid_cgroup(target_pid, pid_cgroup_buf, sizeof(pid_cgroup_buf));
        if (prc != 0) {
            if (json_mode) {
                CgroupStats err_stats;
                memset(&err_stats, 0, sizeof(err_stats));
                snprintf(err_stats.error_msg, sizeof(err_stats.error_msg),
                         "Failed to resolve cgroup v2 path for PID %ld", target_pid);
                print_stats_json(&err_stats, NULL, 0);
            } else {
                fprintf(stderr, "[ERROR] Failed to resolve cgroup v2 path for PID %ld (%s)\n",
                        target_pid, strerror(-prc));
            }
            return EXIT_FAILURE;
        }
        target_path = pid_cgroup_buf;
    }

    signal(SIGINT, handle_signal);
    signal(SIGTERM, handle_signal);

    CgroupStats prev_stats, curr_stats;
    struct timespec prev_ts = {0, 0}, now_ts = {0, 0};
    char subgroups[MAX_SUBGROUPS][MAX_NAME_LEN];
    bool has_prev = false;

    do {
        int res = read_cgroup_stats(target_path, &curr_stats);
        clock_gettime(CLOCK_MONOTONIC, &now_ts);

        // In one-shot CLI mode, take a brief 100ms delta so live CPU % is populated immediately.
        if (res == 0 && !has_prev && watch_interval == 0.0 && !json_mode &&
            curr_stats.cpu_available && keep_running) {
            prev_stats = curr_stats;
            prev_ts = now_ts;
            sleep_seconds(0.10);
            if (keep_running && read_cgroup_stats(target_path, &curr_stats) == 0) {
                clock_gettime(CLOCK_MONOTONIC, &now_ts);
                has_prev = true;
            }
        }

        if (res == 0 && has_prev) {
            double elapsed = timespec_diff_sec(&prev_ts, &now_ts);
            compute_cpu_percentage(&prev_stats, &curr_stats, elapsed);
        }

        int sub_count = (res == 0)
                      ? list_sub_cgroups(target_path, subgroups, MAX_SUBGROUPS)
                      : 0;

        if (json_mode) {
            print_stats_json(&curr_stats, subgroups, sub_count);
            fflush(stdout);
        } else {
            if (watch_interval > 0.0) {
                printf("\033[2J\033[H");
            }
            print_stats_table(&curr_stats, subgroups, sub_count);
        }

        if (res != 0) {
            return EXIT_FAILURE;
        }

        prev_stats = curr_stats;
        prev_ts = now_ts;
        has_prev = true;

        if (watch_interval > 0.0 && keep_running) {
            sleep_seconds(watch_interval);
        }
    } while (watch_interval > 0.0 && keep_running);

    return EXIT_SUCCESS;
}
