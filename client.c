// ############## LLM Generated Code Begins ##############

#include "sham.h"

#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <stdbool.h>
#include <stdarg.h>
#include <time.h>
#include <sys/time.h>
#include <string.h>
#include <errno.h>
#include <unistd.h>
#include <fcntl.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>

// -------- Logging
static FILE *g_log = NULL;
static void log_init(const char *role_filename) {
    const char *env = getenv("RUDP_LOG"); if (env && *env) g_log = fopen(role_filename, "w");
}
static void log_close(void) { if (g_log) fclose(g_log), g_log = NULL; }
static void logf_ts(const char *fmt, ...) {
    if (!g_log) return;
    struct timeval tv; gettimeofday(&tv, NULL);
    time_t cur = tv.tv_sec; struct tm lt; localtime_r(&cur, &lt);
    char tb[32];
    strftime(tb, sizeof(tb), "%Y-%m-%d %H:%M:%S", &lt);
    fprintf(g_log, "[%s.%06ld] [LOG] ", tb, (long)tv.tv_usec);
    va_list ap; va_start(ap, fmt); vfprintf(g_log, fmt, ap); va_end(ap);
    fputc('\n', g_log); fflush(g_log);
}

// -------- UDP helpers
static int udp_socket(void) {
    int s = socket(AF_INET, SOCK_DGRAM, 0);
    if (s < 0) { perror("socket"); exit(1); }
    return s;
}
static ssize_t send_packet(int s, const struct sockaddr_in *to, const sham_header_t *h,
                           const uint8_t *payload, size_t len) {
    uint8_t buf[SHAM_HDR_LEN + SHAM_MSS_DATA];
    sham_pack(h, buf);
    if (len > SHAM_MSS_DATA) len = SHAM_MSS_DATA;
    if (len) memcpy(buf + SHAM_HDR_LEN, payload, len);
    return sendto(s, buf, SHAM_HDR_LEN + len, 0, (const struct sockaddr*)to, sizeof(*to));
}
static ssize_t recv_packet(int s, struct sockaddr_in *from, sham_header_t *out_h,
                           uint8_t *payload, size_t max_payload) {
    uint8_t buf[SHAM_HDR_LEN + SHAM_MSS_DATA];
    socklen_t sl = sizeof(*from);
    ssize_t n = recvfrom(s, buf, sizeof(buf), 0, (struct sockaddr*)from, &sl);
    if (n < 0) return n;
    if (n < SHAM_HDR_LEN) return -1;
    sham_unpack(buf, out_h);
    size_t pay = (n - SHAM_HDR_LEN);
    if (pay > max_payload) pay = max_payload;
    if (pay && payload) memcpy(payload, buf + SHAM_HDR_LEN, pay);
    return (ssize_t)pay;
}

// -------- Random drop --------
static double g_loss_rate = 0.0;

static bool should_drop_rx(const sham_header_t *h) {
    if (g_loss_rate <= 0.0) return false;
    double r = (double)rand() / (double)RAND_MAX;
    (void)h;
    return r < g_loss_rate;
}
static void log_drop_rx(const sham_header_t *h, ssize_t paylen) {
    if (!g_log) return;
    char flags[8] = {0};
    flags[0] = (h->flags & SHAM_FLAG_SYN) ? 'S' : '-';
    flags[1] = (h->flags & SHAM_FLAG_ACK) ? 'A' : '-';
    flags[2] = (h->flags & SHAM_FLAG_FIN) ? 'F' : '-';
    flags[3] = 0;
    logf_ts("DROP DATA SEQ=%u", h->seq_num);
}

// -------- Handshake--------
static void three_way_handshake(int s, const struct sockaddr_in *peer,
                                uint32_t *cli_isn, uint32_t *srv_isn_next,
                                uint32_t *cli_next_ack)
{
    *cli_isn = (uint32_t)(rand() & 0x7fffffff);
    sham_header_t syn = sham_make(*cli_isn, 0, SHAM_FLAG_SYN, SHAM_RECV_BUF_CAP);
    send_packet(s, peer, &syn, NULL, 0);
    logf_ts("SND SYN SEQ=%u", syn.seq_num);

    struct timeval last_tx; gettimeofday(&last_tx, NULL);

    for (;;) {
        fd_set rd; FD_ZERO(&rd); FD_SET(s, &rd);
        struct timeval to = { .tv_sec = 0, .tv_usec = 50 * 1000 };
        int rc = select(s+1, &rd, NULL, NULL, &to);
        if (rc < 0) { if (errno == EINTR) continue; perror("select"); exit(1); }

        if (FD_ISSET(s, &rd)) {
            sham_header_t h; uint8_t dummy[1]; struct sockaddr_in from;
            ssize_t pay = recv_packet(s, &from, &h, dummy, sizeof(dummy));
            if (pay >= 0) {
                if (should_drop_rx(&h)) { log_drop_rx(&h, pay); goto timeout_check; }
                if ((h.flags & SHAM_FLAG_SYN) && (h.flags & SHAM_FLAG_ACK) && h.ack_num == (*cli_isn + 1)) {
                    logf_ts("RCV SYN-ACK SEQ=%u ACK=%u", h.seq_num, h.ack_num);
                    *srv_isn_next = h.seq_num + 1;
                    *cli_next_ack = h.seq_num + 1;
                    sham_header_t ack = sham_make(*cli_isn + 1, *srv_isn_next, SHAM_FLAG_ACK, SHAM_RECV_BUF_CAP);
                    send_packet(s, peer, &ack, NULL, 0);
                    logf_ts("SND ACK FOR SYN ACK=%u", ack.ack_num);
                    return;
                }
            }
        }

    timeout_check:
        {
            struct timeval now; gettimeofday(&now, NULL);
            long ms = (now.tv_sec - last_tx.tv_sec) * 1000 + (now.tv_usec - last_tx.tv_usec)/1000;
            if (ms >= SHAM_RTO_MS) {
                send_packet(s, peer, &syn, NULL, 0);
                logf_ts("TIMEOUT SEQ=%u", syn.seq_num);
                logf_ts("RETX DATA SEQ=%u LEN=%zu", syn.seq_num, 0);
                gettimeofday(&last_tx, NULL);
            }
        }
    }
}

static void four_way_close_client(int s, const struct sockaddr_in *peer,
                                  uint32_t *cli_seq, uint32_t peer_next_ack) {
    sham_header_t fin = sham_make((*cli_seq)++, peer_next_ack, SHAM_FLAG_FIN, SHAM_RECV_BUF_CAP);
    send_packet(s, peer, &fin, NULL, 0);
    logf_ts("SND FIN SEQ=%u", fin.seq_num);
    struct timeval last_tx; gettimeofday(&last_tx, NULL);
    uint32_t our_fin_seq = fin.seq_num;

    bool got_ack = false, got_fin = false;

    for (;;) {
        fd_set rd; FD_ZERO(&rd); FD_SET(s, &rd);
        struct timeval to = { .tv_sec = 0, .tv_usec = 50 * 1000 };
        int rc = select(s+1, &rd, NULL, NULL, &to);
        if (rc < 0) { if (errno == EINTR) continue; perror("select"); break; }

        if (FD_ISSET(s, &rd)) {
            sham_header_t h; uint8_t dummy[1]; struct sockaddr_in from;
            ssize_t pay = recv_packet(s, &from, &h, dummy, sizeof(dummy));
            if (pay < 0) goto rto_check;
            if (should_drop_rx(&h)) { log_drop_rx(&h, pay); goto rto_check; }

            if (!got_ack && (h.flags & SHAM_FLAG_ACK) && h.ack_num >= our_fin_seq + 1) {
                logf_ts("RCV ACK FOR FIN ACK=%u", h.ack_num);
                got_ack = true;
            } else if (h.flags & SHAM_FLAG_FIN) {
                logf_ts("RCV FIN SEQ=%u", h.seq_num);
                sham_header_t ack = sham_make(*cli_seq, h.seq_num + 1, SHAM_FLAG_ACK, SHAM_RECV_BUF_CAP);
                send_packet(s, peer, &ack, NULL, 0);
                logf_ts("SND ACK ACK=%u", ack.ack_num);
                got_fin = true; break;
            }
        }

    rto_check:
        if (!got_ack) {
            struct timeval now; gettimeofday(&now, NULL);
            long ms = (now.tv_sec - last_tx.tv_sec) * 1000 + (now.tv_usec - last_tx.tv_usec)/1000;
            if (ms >= SHAM_RTO_MS) {
                sham_header_t fin_r = sham_make(our_fin_seq, peer_next_ack, SHAM_FLAG_FIN, SHAM_RECV_BUF_CAP);
                send_packet(s, peer, &fin_r, NULL, 0);
                logf_ts("TIMEOUT SEQ=%u", fin_r.seq_num);
                logf_ts("RETX FIN SEQ=%u", fin_r.seq_num);
                gettimeofday(&last_tx, NULL);
            }
        }
    }

    (void)got_fin;
}

// -------- Sliding window sender for file/chat------------
typedef struct {
    bool     in_use;
    uint32_t seq;
    size_t   len;
    uint8_t  data[SHAM_MSS_DATA];
    struct timeval sent_at;
} snd_slot_t;

static long ms_since(const struct timeval *t) {
    struct timeval now; gettimeofday(&now, NULL);
    return (now.tv_sec - t->tv_sec) * 1000 + (now.tv_usec - t->tv_usec)/1000;
}

static void process_ack_and_cleanup(snd_slot_t *slots, int nslots, uint32_t ack_num) {
    for (int i = 0; i < nslots; ++i) {
        if (slots[i].in_use) {
            uint32_t end = slots[i].seq + (uint32_t)slots[i].len;
            if (end <= ack_num) slots[i].in_use = false;
        }
    }
}

static void maybe_retransmit_timeouts(int s, const struct sockaddr_in *peer,
                                      snd_slot_t *slots, int nslots) {
    for (int i = 0; i < nslots; ++i) {
        if (slots[i].in_use) {
            if (ms_since(&slots[i].sent_at) >= SHAM_RTO_MS) {
                sham_header_t h = sham_make(slots[i].seq, 0, 0, 0);
                send_packet(s, peer, &h, slots[i].data, slots[i].len);
                gettimeofday(&slots[i].sent_at, NULL);
                logf_ts("TIMEOUT SEQ=%u", h.seq_num);
                logf_ts("RETX DATA SEQ=%u LEN=%zu", h.seq_num, slots[i].len);
            }
        }
    }
}

// -------- File transfer (default mode) --------
typedef struct {
    int fd;
    bool sent_name;
    const char *out_name;
} file_refill_ctx_t;

static void send_file_with_window(int s, const struct sockaddr_in *peer,
                                  int in_fd, const char *out_name,
                                  uint32_t cli_isn, uint32_t srv_isn_next) {
    uint32_t next_seq = cli_isn + 1;
    uint32_t last_acked = cli_isn;
    uint16_t peer_adv_win = 0xFFFF;

    snd_slot_t slots[SHAM_SND_WIN_PKTS]; memset(slots, 0, sizeof(slots));
    file_refill_ctx_t ctx = { .fd = in_fd, .sent_name = false, .out_name = out_name };

    for (;;) {
        size_t inflight = 0;
        for (int i=0;i<SHAM_SND_WIN_PKTS;i++) if (slots[i].in_use) inflight += slots[i].len;

        while (inflight < (size_t)peer_adv_win) {
            int free_i = -1; for (int i=0;i<SHAM_SND_WIN_PKTS;i++) if (!slots[i].in_use) { free_i = i; break; }
            if (free_i < 0) break;

            uint8_t buf[SHAM_MSS_DATA];
            int got;
            if (!ctx.sent_name) {
                size_t n = 0; const char *pre = "NAME:"; size_t pl = 5;
                memcpy(buf + n, pre, pl); n += pl;
                size_t nl = strlen(ctx.out_name);
                if (nl > SHAM_MSS_DATA - n - 2) nl = SHAM_MSS_DATA - n - 2;
                memcpy(buf + n, ctx.out_name, nl); n += nl; buf[n++] = '\n';
                got = (int)n; ctx.sent_name = true;
            } else {
                ssize_t r = read(ctx.fd, buf, SHAM_MSS_DATA);
                if (r <= 0) { got = 0; } else got = (int)r;
            }
            if (got <= 0) break;

            slots[free_i].in_use = true;
            slots[free_i].seq = next_seq;
            slots[free_i].len = (size_t)got;
            memcpy(slots[free_i].data, buf, (size_t)got);

            sham_header_t h = sham_make(slots[free_i].seq, srv_isn_next, 0, 0);
            send_packet(s, peer, &h, slots[free_i].data, slots[free_i].len);
            gettimeofday(&slots[free_i].sent_at, NULL);
            logf_ts("SND DATA SEQ=%u LEN=%zu", h.seq_num, slots[free_i].len);

            next_seq += (uint32_t)slots[free_i].len;
            inflight += slots[free_i].len;

            int in_use_count = 0; for (int i=0;i<SHAM_SND_WIN_PKTS;i++) if (slots[i].in_use) ++in_use_count;
            if (in_use_count >= SHAM_SND_WIN_PKTS) break;
        }

        bool any_inflight = false; for (int i=0;i<SHAM_SND_WIN_PKTS;i++) if (slots[i].in_use) { any_inflight = true; break; }
        if (!any_inflight && ctx.sent_name) {
            four_way_close_client(s, peer, &next_seq, srv_isn_next);
            break;
        }

        fd_set rd; FD_ZERO(&rd); FD_SET(s, &rd);
        struct timeval to = { .tv_sec = 0, .tv_usec = 50 * 1000 };
        int rc = select(s+1, &rd, NULL, NULL, &to);
        if (rc < 0) { if (errno == EINTR) continue; perror("select"); exit(1); }

        if (FD_ISSET(s, &rd)) {
            sham_header_t h; uint8_t dummy[1]; struct sockaddr_in from;
            ssize_t pay = recv_packet(s, &from, &h, dummy, sizeof(dummy));
            if (pay >= 0 && (h.flags & SHAM_FLAG_ACK)) {
                if (should_drop_rx(&h)) { log_drop_rx(&h, pay); }
                else {
                    if ((h.flags & SHAM_FLAG_SYN) && (h.flags & SHAM_FLAG_ACK)) {
                        sham_header_t ack = sham_make(next_seq, h.seq_num + 1, SHAM_FLAG_ACK, SHAM_RECV_BUF_CAP);
                        send_packet(s, peer, &ack, NULL, 0);
                        logf_ts("SND ACK FOR SYN ACK=%u", ack.ack_num);
                        continue;
                    }
                    if (h.window_size) peer_adv_win = h.window_size;
                    uint32_t old = last_acked;
                    if (h.ack_num > last_acked) {
                        last_acked = h.ack_num;
                        process_ack_and_cleanup(slots, SHAM_SND_WIN_PKTS, last_acked);
                        logf_ts("RCV ACK=%u WIN=%u", last_acked, peer_adv_win);
                    } else {
                        logf_ts("RCV DUPACK=%u WIN=%u", h.ack_num, peer_adv_win);
                    }
                }
            }
        }

        maybe_retransmit_timeouts(s, peer, slots, SHAM_SND_WIN_PKTS);
    }
}

// -------- Chat mode --------
static void chat_loop_client(int s, const struct sockaddr_in *peer,
                             uint32_t cli_isn, uint32_t srv_isn_next) {
    uint32_t cli_seq   = cli_isn + 1;
    uint32_t expect_seq = srv_isn_next;

    bool     pending = false;
    uint32_t pend_seq = 0; size_t pend_len = 0;
    uint8_t  pend_data[SHAM_MSS_DATA];
    struct timeval pend_sent_at;

    bool     has_queued = false;
    char     queued_line[SHAM_MSS_DATA]; size_t queued_len = 0;

    // printf("You: "); fflush(stdout);

    for (;;) {
        fd_set rd; FD_ZERO(&rd); FD_SET(s, &rd); FD_SET(STDIN_FILENO, &rd);
        int nf = (s > STDIN_FILENO ? s : STDIN_FILENO) + 1;
        struct timeval tv = { .tv_sec = 0, .tv_usec = 50 * 1000 };
        int rc = select(nf, &rd, NULL, NULL, &tv);
        if (rc < 0) { if (errno == EINTR) continue; perror("select"); break; }

        if (FD_ISSET(s, &rd)) {
            sham_header_t h; uint8_t payload[SHAM_MSS_DATA]; struct sockaddr_in from;
            ssize_t n = recv_packet(s, &from, &h, payload, sizeof(payload));
            if (n < 0) goto timeouts;
            if (should_drop_rx(&h)) { log_drop_rx(&h, n); goto timeouts; }
            if ((h.flags & SHAM_FLAG_SYN) && (h.flags & SHAM_FLAG_ACK)) {
                sham_header_t ack = sham_make(cli_seq, h.seq_num + 1, SHAM_FLAG_ACK, SHAM_RECV_BUF_CAP);
                send_packet(s, peer, &ack, NULL, 0);
                logf_ts("SND ACK FOR SYN ACK=%u", ack.ack_num);
                continue;
            }
            if (h.flags & SHAM_FLAG_ACK) {
                if (pending && h.ack_num >= pend_seq + pend_len) {
                    pending = false;
                    if (has_queued) {
                        sham_header_t dh = sham_make(cli_seq, expect_seq, 0, SHAM_RECV_BUF_CAP);
                        memcpy(pend_data, queued_line, queued_len);
                        pend_len = queued_len; pend_seq = cli_seq;
                        send_packet(s, peer, &dh, pend_data, pend_len);
                        gettimeofday(&pend_sent_at, NULL);
                        logf_ts("SND DATA SEQ=%u LEN=%zu", dh.seq_num, pend_len);
                        cli_seq += (uint32_t)pend_len;
                        pending = true; has_queued = false;
                    }
                }
            }

            if (n > 0) {
                bool in_order = (h.seq_num == expect_seq);

                if (in_order && n == 5 && memcmp(payload, "/quit", 5) == 0) {
                    expect_seq += (uint32_t)n;
                    sham_header_t ack = sham_make(cli_seq, expect_seq, SHAM_FLAG_ACK, SHAM_RECV_BUF_CAP);
                    send_packet(s, peer, &ack, NULL, 0);
                    logf_ts("SND ACK=%u", ack.ack_num);
                    four_way_close_client(s, peer, &cli_seq, expect_seq);
                    break;
                }

                if (in_order) {
                    printf("Server: %.*s\n", (int)n, payload); fflush(stdout);
                    expect_seq += (uint32_t)n;
                }

                sham_header_t ack = sham_make(cli_seq, expect_seq, SHAM_FLAG_ACK, SHAM_RECV_BUF_CAP);
                send_packet(s, peer, &ack, NULL, 0);
                logf_ts("SND ACK=%u", ack.ack_num);

                if (n == 5 && memcmp(payload, "/quit", 5) == 0) {
                    four_way_close_client(s, peer, &cli_seq, expect_seq);
                    break;
                }
                // printf("You: "); fflush(stdout);
            }

            if (h.flags & SHAM_FLAG_FIN) {
                logf_ts("RCV FIN SEQ=%u", h.seq_num);
                sham_header_t ack = sham_make(cli_seq, h.seq_num + 1, SHAM_FLAG_ACK, SHAM_RECV_BUF_CAP);
                send_packet(s, peer, &ack, NULL, 0);
                four_way_close_client(s, peer, &cli_seq, h.seq_num + 1);
                break;
            }
        }

    timeouts:
        if (pending && ms_since(&pend_sent_at) >= SHAM_RTO_MS) {
            sham_header_t dh = sham_make(pend_seq, expect_seq, 0, SHAM_RECV_BUF_CAP);
            send_packet(s, peer, &dh, pend_data, pend_len);
            gettimeofday(&pend_sent_at, NULL);
            logf_ts("TIMEOUT SEQ=%u", pend_seq);
            logf_ts("RETX DATA SEQ=%u LEN=%zu", pend_seq, pend_len);

        }

        if (FD_ISSET(STDIN_FILENO, &rd)) {
            char line[SHAM_MSS_DATA]; ssize_t r = read(STDIN_FILENO, line, sizeof(line));
            if (r <= 0) continue;
            size_t len = (size_t)r; while (len && (line[len-1]=='\n' || line[len-1]=='\r')) len--;

            if (len == 5 && !memcmp(line, "/quit", 5)) {
                four_way_close_client(s, peer, &cli_seq, expect_seq);
                break;
            }

            if (!pending) {
                printf("You: %.*s\n", (int)len, line); fflush(stdout);
                sham_header_t dh = sham_make(cli_seq, expect_seq, 0, SHAM_RECV_BUF_CAP);
                memcpy(pend_data, line, len);
                pend_len = len; pend_seq = cli_seq;
                send_packet(s, peer, &dh, pend_data, pend_len);
                gettimeofday(&pend_sent_at, NULL);
                logf_ts("SND DATA SEQ=%u LEN=%zu", dh.seq_num, pend_len);
                cli_seq += (uint32_t)pend_len;
                pending = true;
                // printf("You: "); fflush(stdout);
            } else {
                memcpy(queued_line, line, len); queued_len = len; has_queued = true;
            }
        }
    }
}

// -------- CLI parsing & main --------
static void usage_and_exit(void) {
    fprintf(stderr,
        "Usage:\n"
        "  File: ./client <server_ip> <server_port> <input_file> <output_file_name> [loss_rate]\n"
        "  Chat: ./client <server_ip> <server_port> --chat [loss_rate]\n"
    );
    exit(1);
}

int main(int argc, char **argv) {
    if (argc < 4) usage_and_exit();

    bool chat = false;
    const char *server_ip = argv[1];
    char *end = NULL; 
    long p = strtol(argv[2], &end, 10);
    if (!argv[2][0] || *end || p <= 0 || p > 65535) usage_and_exit();
    uint16_t port = (uint16_t)p;

    double loss_rate = 0.0;
    const char *input_path = NULL;
    const char *output_name = NULL;

    if (strcmp(argv[3], "--chat") == 0) {
        chat = true;
        if (argc >= 5) loss_rate = atof(argv[4]);
    } else {
        if (argc < 5) usage_and_exit();
        input_path = argv[3];
        output_name = argv[4];
        if (argc >= 6) loss_rate = atof(argv[5]);
    }
    g_loss_rate = loss_rate;
    srand((unsigned)time(NULL));
    log_init("client_log.txt");

    int s = udp_socket();
    struct sockaddr_in peer; memset(&peer, 0, sizeof(peer));
    peer.sin_family = AF_INET; peer.sin_port = htons(port);
    if (inet_pton(AF_INET, server_ip, &peer.sin_addr) != 1) { perror("inet_pton"); exit(1); }

    uint32_t cli_isn=0, srv_isn_next=0, cli_next_ack=0;
    three_way_handshake(s, &peer, &cli_isn, &srv_isn_next, &cli_next_ack);

    if (chat) {
        chat_loop_client(s, &peer, cli_isn, srv_isn_next);
    } else {
        int fd = open(input_path, O_RDONLY);
        if (fd < 0) { perror("open input"); exit(1); }
        send_file_with_window(s, &peer, fd, output_name, cli_isn, srv_isn_next);
        close(fd);
    }

    log_close();
    return 0;
}
// ############## LLM Generated Code Ends ##############