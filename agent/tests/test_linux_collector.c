/* Red-capable regression benchmark for Linux process attribution.
 *
 * It compiles the production collector against a fixture proc root, creates
 * many processes with many descriptors and 64 sockets, then asserts that one
 * collection stays within one descriptor-index walk. The pre-refactor
 * collector called FindProcessForInode once per socket and failed this budget. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <ftw.h>
#include <limits.h>
#include <sys/stat.h>
#include <unistd.h>

static const char* g_fixture_root;
#define OMINULL_PROC_ROOT g_fixture_root
#define main ominull_linux_agent_main_unused
#include "../linux/main.c"
#undef main

#define FIXTURE_PROCESSES 128
#define FIXTURE_FDS 32
#define FIXTURE_SOCKETS 64

static int failures;

static void check(int condition, const char* message) {
    if (!condition) {
        fprintf(stderr, "[-] %s\n", message);
        failures++;
    }
}

static void mkdir_or_die(const char* path) {
    if (mkdir(path, 0755) != 0 && errno != EEXIST) {
        perror(path);
        exit(1);
    }
}

static void link_or_die(const char* target, const char* path) {
    if (symlink(target, path) != 0) {
        perror(path);
        exit(1);
    }
}

static void join_path(char* out, size_t out_len, const char* base, const char* suffix) {
    size_t base_len = strlen(base);
    size_t suffix_len = strlen(suffix);
    if (base_len + 1 + suffix_len >= out_len) {
        fprintf(stderr, "path too long\n");
        exit(1);
    }
    memcpy(out, base, base_len);
    out[base_len] = '/';
    memcpy(out + base_len + 1, suffix, suffix_len + 1);
}

static int remove_tree_entry(const char* path, const struct stat* st, int type, struct FTW* state) {
    (void)st;
    (void)type;
    (void)state;
    return remove(path);
}


static void test_socket_state_filter(void) {
    check(IsReportableSocketState(0x01), "ESTABLISHED was not reportable");
    check(IsReportableSocketState(0x02), "SYN_SENT was not reportable");
    check(IsReportableSocketState(0x04), "FIN_WAIT1 was not reportable");
    check(IsReportableSocketState(0x05), "FIN_WAIT2 was not reportable");
    check(!IsReportableSocketState(0x06), "TIME_WAIT was reported as a live flow");
    check(!IsReportableSocketState(0x07), "CLOSE was reported as a live flow");
    check(!IsReportableSocketState(0x08), "CLOSE_WAIT was reported as a live flow");
    check(!IsReportableSocketState(0x09), "LAST_ACK was reported as a live flow");
    check(!IsReportableSocketState(0x0A), "LISTEN was reported as a live flow");
    check(!IsReportableSocketState(0x0B), "CLOSING was reported as a live flow");
}

/* A batch has fewer slots than a busy host has sockets. The socket that moved
 * bytes has to win one, whatever order /proc happened to list it in. */
static void test_active_flows_win_the_batch(void) {
    enum { CANDIDATES = 4 };
    FLOW_CANDIDATE candidates[CANDIDATES];
    PROC_SOCKET_OWNER owners[CANDIDATES];
    size_t order[CANDIDATES];
    memset(candidates, 0, sizeof(candidates));
    memset(owners, 0, sizeof(owners));

    for (size_t i = 0; i < CANDIDATES; i++) {
        snprintf(candidates[i].src_ip, sizeof(candidates[i].src_ip), "10.0.0.9");
        snprintf(candidates[i].dst_ip, sizeof(candidates[i].dst_ip), "10.0.0.%u", (unsigned)(20 + i));
        candidates[i].dst_port = (uint16_t)(9000 + i);
        candidates[i].inode = 70000UL + i;
        owners[i].pid = (uint32_t)(70000 + i);
    }
    candidates[CANDIDATES - 1].bytes_out = 4096;

    size_t selected = SelectFlowCandidates(candidates, owners, CANDIDATES, 2, order);
    check(selected == 2, "selection did not fill the available slots");
    check(order[0] == CANDIDATES - 1, "the socket that moved bytes did not win a slot");
}

/* The hub already knows it received the heartbeat; describing that same socket
 * back to it is not telemetry. Anywhere else this binary connects still is. */
static void test_own_hub_flow_is_not_reported(void) {
    LINUX_AGENT_CONFIG config;
    memset(&config, 0, sizeof(config));
    snprintf(config.hub_url, sizeof(config.hub_url), "https://10.0.0.58:9443");
    SetSelfHubPeer(&config);
    check(g_HubPeerPort == 9443, "the hub port was not taken from the configured URL");
    check(strcmp(g_HubPeerAddr, "10.0.0.58") == 0, "the hub address was not taken from the configured URL");

    FLOW_CANDIDATE candidate;
    memset(&candidate, 0, sizeof(candidate));
    snprintf(candidate.dst_ip, sizeof(candidate.dst_ip), "10.0.0.58");
    candidate.dst_port = 9443;
    check(IsOwnHubFlow(&candidate, g_SelfPid), "this agent's own hub connection was reported");
    check(!IsOwnHubFlow(&candidate, g_SelfPid + 1),
          "another process talking to the hub was suppressed");

    candidate.dst_port = 443;
    check(!IsOwnHubFlow(&candidate, g_SelfPid),
          "this agent reaching the hub's address on another port was suppressed");
    snprintf(candidate.dst_ip, sizeof(candidate.dst_ip), "10.0.0.59");
    candidate.dst_port = 9443;
    check(!IsOwnHubFlow(&candidate, g_SelfPid),
          "this agent reaching a different address was suppressed");

    /* An unconfigured hub must not suppress anything at all. */
    memset(&config, 0, sizeof(config));
    SetSelfHubPeer(&config);
    snprintf(candidate.dst_ip, sizeof(candidate.dst_ip), "10.0.0.58");
    check(!IsOwnHubFlow(&candidate, g_SelfPid), "an unconfigured hub suppressed a real flow");
}

static void make_fixture(void) {
    char template_path[] = "/tmp/ominull-linux-collector.XXXXXX";
    g_fixture_root = mkdtemp(template_path);
    if (!g_fixture_root) {
        perror("mkdtemp");
        exit(1);
    }

    char path[PATH_MAX];
    snprintf(path, sizeof(path), "%s/net", g_fixture_root);
    mkdir_or_die(path);
    snprintf(path, sizeof(path), "%s/net/tcp", g_fixture_root);
    FILE* tcp = fopen(path, "w");
    if (!tcp) {
        perror(path);
        exit(1);
    }
    fputs("  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n", tcp);
    /* Finished sockets, listed first so that a collector which ignores the
     * state field would spend its first slots on them. TIME_WAIT, CLOSE_WAIT,
     * LAST_ACK and CLOSING cannot carry another byte; a leaked descriptor can
     * sit in CLOSE_WAIT for days, reporting a zero-byte delta on every pass. */
    static const char* dead_states[] = {"06", "08", "09", "0B", "07", "0A"};
    for (int i = 0; i < (int)(sizeof(dead_states) / sizeof(dead_states[0])); i++) {
        fprintf(tcp, "%d: 0100000A:%04X 0400000A:0050 %s 00000000:00000000 00:00000000 0 1000 0 %lu\n",
                900 + i, 5000 + i, dead_states[i], 60000UL + (unsigned long)i);
    }
    /* A live socket no process in the fixture owns. The collector must say so
     * rather than name a system binary that is not running. */
    fprintf(tcp, "%d: 0100000A:%04X 0500000A:0050 01 00000000:00000000 00:00000000 0 1000 0 %lu\n",
            800, 5100, 60100UL);
    for (int i = 0; i < FIXTURE_SOCKETS / 2; i++) {
        fprintf(tcp, "%d: 0100000A:%04X 0300000A:0050 01 00000000:%08X 00:00000000 0 1000 0 %lu\n",
                i, 4000 + i, i, 50000UL + (unsigned long)i);
    }
    fclose(tcp);

    snprintf(path, sizeof(path), "%s/net/tcp6", g_fixture_root);
    FILE* tcp6 = fopen(path, "w");
    if (!tcp6) {
        perror(path);
        exit(1);
    }
    fputs("  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n", tcp6);
    for (int i = FIXTURE_SOCKETS / 2; i < FIXTURE_SOCKETS; i++) {
        fprintf(tcp6, "%d: 00000000000000000000000002000000:%04X B80D0120000000000000000001000000:0050 01 00000000:%08X 00:00000000 0 1000 0 %lu\n",
                i, 4000 + i, i, 50000UL + (unsigned long)i);
    }
    fclose(tcp6);

    for (int process = 0; process < FIXTURE_PROCESSES; process++) {
        unsigned int pid = 1000U + (unsigned int)process;
        snprintf(path, sizeof(path), "%s/%u", g_fixture_root, pid);
        mkdir_or_die(path);
        char fd_dir[PATH_MAX];
        join_path(fd_dir, sizeof(fd_dir), path, "fd");
        mkdir_or_die(fd_dir);
        for (int fd = 0; fd < FIXTURE_FDS; fd++) {
            char fd_path[PATH_MAX];
            char fd_name[32];
            snprintf(fd_name, sizeof(fd_name), "%d", fd);
            join_path(fd_path, sizeof(fd_path), fd_dir, fd_name);
            char target[64];
            if (process < FIXTURE_SOCKETS && fd == FIXTURE_FDS - 1) {
                snprintf(target, sizeof(target), "socket:[%lu]", 50000UL + (unsigned long)process);
            } else {
                snprintf(target, sizeof(target), "pipe:[%u]", process * FIXTURE_FDS + fd + 1);
            }
            link_or_die(target, fd_path);
        }
        char exe_path[PATH_MAX];
        join_path(exe_path, sizeof(exe_path), path, "exe");
        link_or_die("/usr/bin/fixture-process", exe_path);
    }
}

static void test_legacy_config(void) {
    char path[] = "/tmp/ominull-linux-config.XXXXXX";
    int fd = mkstemp(path);
    check(fd >= 0, "could not create legacy config fixture");
    if (fd < 0) return;

    FILE* config_file = fdopen(fd, "w");
    check(config_file != NULL, "could not open legacy config fixture");
    if (!config_file) {
        close(fd);
        unlink(path);
        return;
    }
    fputs("OMINULL_ARGS=--hub https://hub.example.test --key-file /etc/ominull/agent.key "
          "--role workstation --location loc-home --id linux-target --ca /etc/ominull/ca.crt "
          "--client-cert /etc/ominull/client.crt --client-key /etc/ominull/client.key "
          "\n", config_file);
    fclose(config_file);

    LINUX_AGENT_CONFIG config;
    memset(&config, 0, sizeof(config));
    check(LoadConfigFile(&config, path), "legacy config fixture was not readable");
    check(strcmp(config.hub_url, "https://hub.example.test") == 0,
          "legacy config did not preserve hub URL");
    check(strcmp(config.key_path, "/etc/ominull/agent.key") == 0,
          "legacy config did not preserve key path");
    check(strcmp(config.endpoint_id, "linux-target") == 0,
          "legacy config did not preserve endpoint ID");
    check(strcmp(config.ca_path, "/etc/ominull/ca.crt") == 0,
          "legacy config did not preserve CA path");
    check(strcmp(config.client_key_path, "/etc/ominull/client.key") == 0,
          "legacy config did not preserve client key path");
    unlink(path);
}

static void test_package_query(void) {
    char version[64] = {0};
    check(ParsePackageQuery("installed\t1.7.17\n", version, sizeof(version)),
          "installed package query was not parsed");
    check(strcmp(version, "1.7.17") == 0, "package query returned the wrong version");
    check(!ParsePackageQuery("install ok installed\t1.7.17\n", version, sizeof(version)),
          "legacy multi-field package query was accepted");
    check(!ParsePackageQuery("not-installed\t1.7.17\n", version, sizeof(version)),
          "uninstalled package query was accepted");
}

static void test_busy_flows_rotate(void) {
    FLOW_CANDIDATE candidates[8] = {0};
    PROC_SOCKET_OWNER owners[8] = {0};
    size_t order[2];
    bool seen[8] = {0};
    for (size_t i = 0; i < 8; i++) {
        snprintf(candidates[i].dst_ip, 64, "10.0.4.%u", (unsigned)(i + 20));
        candidates[i].dst_port = 9000;
        candidates[i].bytes_out = 5;
        owners[i].pid = 9000 + (unsigned)i;
    }
    for (int round = 0; round < 4; round++) {
        size_t n = SelectFlowCandidates(candidates, owners, 8, 2, order);
        for (size_t i = 0; i < n; i++)
            seen[order[i]] = true;
    }
    for (size_t i = 0; i < 8; i++)
        check(seen[i], "busy flow starved behind fixed table order");
}

static void test_credential_file_boundary(void) {
    char path[] = "/tmp/ominull-key-test-XXXXXX", out[512] = {0}, linkpath[128];
    int fd = mkstemp(path);
    check(fd >= 0, "create credential fixture");
    if (fd < 0) return;
    const char *fixture = "omd_fixture_only_not_a_real_credential\n";
    check(write(fd, fixture, strlen(fixture)) == (ssize_t)strlen(fixture), "write credential fixture");
    check(ReadKeyFile(path, out, sizeof(out)), "private regular credential file rejected");
    check(fchmod(fd, 0644) == 0, "set fixture mode");
    check(!ReadKeyFile(path, out, sizeof(out)), "world-readable credential accepted");
    check(fchmod(fd, 0600) == 0, "restore fixture mode");
    snprintf(linkpath, sizeof(linkpath), "%s-link", path);
    check(symlink(path, linkpath) == 0, "create credential symlink fixture");
    check(!ReadKeyFile(linkpath, out, sizeof(out)), "credential symlink accepted");
    unlink(linkpath); close(fd); unlink(path);
}

static void test_idle_rollup_after_churn(void) {
    const char *peer = "192.0.2.10";
    for (unsigned i = 1; i <= FLOW_DEDUP_CAP; i++)
        ShouldReportFlow(peer, 443, IPPROTO_TCP, i, 0, 0);
    uint32_t pid = FLOW_DEDUP_CAP + 1;
    check(ShouldReportFlow(peer, 443, IPPROTO_TCP, pid, 0, 0), "new flow suppressed at capacity");
    check(!ShouldReportFlow(peer, 443, IPPROTO_TCP, pid, 0, 0), "idle rollup stopped at capacity");
    check(ShouldReportFlow(peer, 443, IPPROTO_TCP, pid, 0, 1), "active transfer suppressed at capacity");
    memset(g_FlowDedup, 0, sizeof(g_FlowDedup));
}

int main(void) {
    test_idle_rollup_after_churn();
    test_credential_file_boundary();
    test_legacy_config();
    test_package_query();
    test_socket_state_filter();
    test_active_flows_win_the_batch();
    test_busy_flows_rotate();
    test_own_hub_flow_is_not_reported();
    make_fixture();

    /* Room for more than the live sockets, so a collector that reported the
     * finished ones would show up as a larger count rather than being hidden
     * by the cap. */
    LINUX_FLOW_EVENT events[FIXTURE_SOCKETS + 16];
    g_ProcDescriptorWalks = 0;
    size_t got = CollectActiveFlows(events, FIXTURE_SOCKETS + 16);

    char message[256];
    snprintf(message, sizeof(message), "fixture produced %d active flows, expected %d", (int)got, FIXTURE_SOCKETS + 1);
    check(got == FIXTURE_SOCKETS + 1, message);
    int unattributed = 0;
    for (size_t i = 0; i < got; i++) {
        if (strcmp(events[i].dst_ip, "10.0.0.5") == 0) {
            unattributed++;
            check(strcmp(events[i].process_path, "unknown") == 0,
                  "an unowned socket was attributed to a process");
            check(events[i].process_id == 0, "an unowned socket carried a process id");
        }
    }
    check(unattributed == 1, "the unowned live socket was not reported");
    for (size_t i = 0; i < got; i++) {
        check(strcmp(events[i].dst_ip, "10.0.0.4") != 0,
              "a finished socket was reported as an active flow");
    }
    size_t ipv6 = 0;
    for (size_t i = 0; i < got; i++) {
        if (strchr(events[i].dst_ip, ':')) {
            ipv6++;
            check(strcmp(events[i].src_ip, "::2") == 0, "IPv6 local address was not decoded from tcp6");
            check(strcmp(events[i].dst_ip, "2001:db8::1") == 0,
                  "IPv6 remote address was not decoded from tcp6");
        }
    }
    check(ipv6 == FIXTURE_SOCKETS / 2, "collector lost IPv6 rows");

    unsigned long one_index_walk = (unsigned long)FIXTURE_PROCESSES * FIXTURE_FDS;
    unsigned long allowed = one_index_walk + (unsigned long)FIXTURE_SOCKETS * 4UL;
    snprintf(message, sizeof(message), "collector performed %lu descriptor reads, budget is %lu",
             g_ProcDescriptorWalks, allowed);
    check(g_ProcDescriptorWalks <= allowed, message);

    nftw(g_fixture_root, remove_tree_entry, 16, FTW_DEPTH | FTW_PHYS);
    if (failures) {
        fprintf(stderr, "[-] Linux collector feedback loop failed\n");
        return 1;
    }
    printf("[+] Linux collector feedback loop passed: %lu descriptor reads\n", g_ProcDescriptorWalks);
    return 0;
}
