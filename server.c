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
#include <openssl/md5.h>

// -------- Logging
static FILE *g_log = NULL;

static void log_init(const char *role_filename) {
    const char *env = getenv("RUDP_LOG");
    if (env && *env) g_log = fopen(role_filename, "w");
}
static void log_close(void) {
    if (g_log) fclose(g_log), g_log = NULL;
}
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

// -------- UDP helpers --------
static int udp_socket_bind(uint16_t port) {
    int s = socket(AF_INET, SOCK_DGRAM, 0);
    if (s < 0) { perror("socket"); exit(1); }
    struct sockaddr_in addr; memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET; addr.sin_addr.s_addr = htonl(INADDR_ANY);
    addr.sin_port = htons(port);
    if (bind(s, (struct sockaddr*)&addr, sizeof(addr)) < 0) { perror("bind"); exit(1); }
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

// -------- Random drop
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
    logf_ts("DROP DATA SEQ=%u",h->seq_num);
}

// -------- Handshake
static void three_way_handshake(int s, struct sockaddr_in *peer,
                                uint32_t *srv_isn, uint32_t *cli_isn_next,
                                uint32_t *srv_next_ack)
{
    sham_header_t syn_h;
    for (;;) {
        sham_header_t h; uint8_t dummy[1]; struct sockaddr_in from;
        ssize_t pay = recv_packet(s, &from, &h, dummy, sizeof(dummy));
        if (pay < 0) continue;
        if (should_drop_rx(&h)) { log_drop_rx(&h, pay); continue; }
        if (h.flags & SHAM_FLAG_SYN) {
            *srv_isn      = (uint32_t)(rand() & 0x7fffffff);
            *cli_isn_next = h.seq_num + 1;
            *srv_next_ack = *cli_isn_next;
            *peer = from;
            syn_h = h;
            logf_ts("RCV SYN SEQ=%u", h.seq_num);
            break;
        }
    }

    sham_header_t synack = sham_make(*srv_isn, *srv_next_ack, SHAM_FLAG_SYN | SHAM_FLAG_ACK, SHAM_RECV_BUF_CAP);
    send_packet(s, peer, &synack, NULL, 0);
    logf_ts("SND SYN-ACK SEQ=%u ACK=%u", synack.seq_num, synack.ack_num);

    struct timeval last_tx; gettimeofday(&last_tx, NULL);

    for (;;) {
        fd_set rd; FD_ZERO(&rd); FD_SET(s, &rd);
        struct timeval to = { .tv_sec = 0, .tv_usec = 50 * 1000 };
        int rc = select(s+1, &rd, NULL, NULL, &to);
        if (rc < 0) { if (errno == EINTR) continue; perror("select"); exit(1); }

        if (FD_ISSET(s, &rd)) {
            sham_header_t h; uint8_t dummy[1]; struct sockaddr_in from;
            ssize_t pay = recv_packet(s, &from, &h, dummy, sizeof(dummy));
            if (pay < 0) continue;
            if (should_drop_rx(&h)) { log_drop_rx(&h, pay); continue; }

            if ((h.flags & SHAM_FLAG_ACK) && h.ack_num == (*srv_isn + 1)) {
                logf_ts("RCV ACK FOR SYN");
                break; //connection finally established brotherrrrr
            }

            if (h.flags & SHAM_FLAG_SYN) {
                logf_ts("RCV DUP SYN SEQ=%u -> RESND SYN-ACK", h.seq_num);
                send_packet(s, peer, &synack, NULL, 0);
                gettimeofday(&last_tx, NULL);
                continue;
            }
        }

        struct timeval now; gettimeofday(&now, NULL);
        long ms = (now.tv_sec - last_tx.tv_sec) * 1000 + (now.tv_usec - last_tx.tv_usec)/1000;
        if (ms >= SHAM_RTO_MS) {
            send_packet(s, peer, &synack, NULL, 0);
            logf_ts("TIMEOUT SEQ=%u", synack.seq_num);
            logf_ts("RETX SYN-ACK SEQ=%u", synack.seq_num);
            gettimeofday(&last_tx, NULL);
        }
    }
}

static void four_way_close_server(int s, const struct sockaddr_in *peer, uint32_t *srv_seq, uint32_t *srv_ack_next, bool peer_initiated)
{
    if (peer_initiated) {
        sham_header_t fin = sham_make((*srv_seq)++, *srv_ack_next, SHAM_FLAG_FIN, SHAM_RECV_BUF_CAP);
        send_packet(s, peer, &fin, NULL, 0);
        uint32_t our_fin_seq = fin.seq_num;
        logf_ts("SND FIN SEQ=%u", fin.seq_num);
        struct timeval last_tx; gettimeofday(&last_tx, NULL);

        for (;;) {
            fd_set rd; FD_ZERO(&rd); FD_SET(s, &rd);
            struct timeval to = { .tv_sec = 0, .tv_usec = 50 * 1000 };
            int rc = select(s+1, &rd, NULL, NULL, &to);
            if (rc < 0) { if (errno == EINTR) continue; perror("select"); break; }

            if (FD_ISSET(s, &rd)) {
                sham_header_t h; uint8_t dummy[1]; struct sockaddr_in from;
                ssize_t pay = recv_packet(s, &from, &h, dummy, sizeof(dummy));
                if (pay < 0) continue;
                if (should_drop_rx(&h)) { log_drop_rx(&h, pay); continue; }

                if ((h.flags & SHAM_FLAG_ACK) && h.ack_num >= our_fin_seq + 1) {
                    logf_ts("RCV ACK FOR FIN ACK=%u", h.ack_num);
                    break;
                }

                if (h.flags & SHAM_FLAG_FIN) {
                    sham_header_t ack = sham_make(*srv_seq, h.seq_num + 1, SHAM_FLAG_ACK, SHAM_RECV_BUF_CAP);
                    send_packet(s, peer, &ack, NULL, 0);
                    logf_ts("RCV DUP FIN -> SND ACK=%u", ack.ack_num);
                }
            }

            struct timeval now; gettimeofday(&now, NULL);
            long ms = (now.tv_sec - last_tx.tv_sec) * 1000 + (now.tv_usec - last_tx.tv_usec)/1000;
            if (ms >= SHAM_RTO_MS) {
                sham_header_t fin_r = sham_make((*srv_seq)-1, *srv_ack_next, SHAM_FLAG_FIN, SHAM_RECV_BUF_CAP);
                send_packet(s, peer, &fin_r, NULL, 0);
                logf_ts("TIMEOUT SEQ=%u", fin_r.seq_num);
                logf_ts("RETX FIN SEQ=%u", fin_r.seq_num);
                gettimeofday(&last_tx, NULL);
            }
        }
    } else {
        bool got_ack_for_our_fin = false, got_peer_fin = false;
        uint32_t peer_fin_seq_plus1 = 0;
        struct timeval last_tx; gettimeofday(&last_tx, NULL);
        uint32_t our_fin_seq = (*srv_seq) - 1;

        for (;;) {
            fd_set rd; FD_ZERO(&rd); FD_SET(s, &rd);
            struct timeval to = { .tv_sec = 0, .tv_usec = 50 * 1000 };
            int rc = select(s+1, &rd, NULL, NULL, &to);
            if (rc < 0) { if (errno == EINTR) continue; perror("select"); break; }

            if (FD_ISSET(s, &rd)) {
                sham_header_t h; uint8_t dummy[1]; struct sockaddr_in from;
                ssize_t pay = recv_packet(s, &from, &h, dummy, sizeof(dummy));
                if (pay < 0) continue;
                if (should_drop_rx(&h)) { log_drop_rx(&h, pay); continue; }

                if (!got_ack_for_our_fin && (h.flags & SHAM_FLAG_ACK) && h.ack_num >= our_fin_seq + 1) {
                    logf_ts("RCV ACK=%u", h.ack_num);
                    got_ack_for_our_fin = true;
                } else if (!got_peer_fin && (h.flags & SHAM_FLAG_FIN)) {
                    logf_ts("RCV FIN SEQ=%u", h.seq_num);
                    peer_fin_seq_plus1 = h.seq_num + 1;
                    got_peer_fin = true;
                    sham_header_t ack = sham_make(*srv_seq, peer_fin_seq_plus1, SHAM_FLAG_ACK, SHAM_RECV_BUF_CAP);
                    send_packet(s, peer, &ack, NULL, 0);
                    logf_ts("SND ACK=%u", ack.ack_num);
                }
            }

            if (got_ack_for_our_fin && got_peer_fin) break;

            if (!got_ack_for_our_fin) {
                struct timeval now; gettimeofday(&now, NULL);
                long ms = (now.tv_sec - last_tx.tv_sec) * 1000 + (now.tv_usec - last_tx.tv_usec)/1000;
                if (ms >= SHAM_RTO_MS) {
                    sham_header_t fin_r = sham_make(our_fin_seq, *srv_ack_next, SHAM_FLAG_FIN, SHAM_RECV_BUF_CAP);
                    send_packet(s, peer, &fin_r, NULL, 0);
                    logf_ts("TIMEOUT FIN SEQ=%u", fin_r.seq_num);
                    logf_ts("RETX FIN SEQ=%u", fin_r.seq_num);
                    gettimeofday(&last_tx, NULL);
                }
            }
        }
    }
}

// Receive path, sliding window + cumulative ACKs 
typedef struct {
    uint32_t seq;
    size_t   len;
    uint8_t  data[SHAM_MSS_DATA];
    bool     used;
} recv_slot_t;

static void file_receive_loop(int s, struct sockaddr_in *peer, uint32_t srv_isn,
                              uint32_t cli_isn_next, uint32_t *srv_seq_io) {
    const int MAX_SLOTS = 2048; // ~2MB buffering worst-case
    recv_slot_t *slots = calloc(MAX_SLOTS, sizeof(recv_slot_t));
    if (!slots) { perror("calloc"); exit(1); }

    size_t buffered = 0;
    uint32_t expect_seq = cli_isn_next;
    uint32_t srv_seq = srv_isn + 1;

    int out_fd = -1;
    char out_name[256] = {0};
    bool name_set = false;

    for (;;) {
        sham_header_t h; uint8_t payload[SHAM_MSS_DATA]; struct sockaddr_in from;
        ssize_t n = recv_packet(s, &from, &h, payload, sizeof(payload));
        if (n < 0) continue;
        if (should_drop_rx(&h)) { log_drop_rx(&h, n); continue; }

        if (h.flags & SHAM_FLAG_FIN) {
            logf_ts("RCV FIN SEQ=%u", h.seq_num);
            sham_header_t ack = sham_make(srv_seq, h.seq_num + 1, SHAM_FLAG_ACK, (uint16_t)(SHAM_RECV_BUF_CAP - buffered));
            send_packet(s, &from, &ack, NULL, 0);
            logf_ts("SND ACK=%u", ack.ack_num);
            uint32_t srv_ack_next = h.seq_num + 1;
            four_way_close_server(s, &from, &srv_seq, &srv_ack_next, true);
            break;
        }

        if (n > 0) {
            logf_ts("RCV DATA SEQ=%u LEN=%zd", h.seq_num, n);
            uint32_t seq = h.seq_num;
            size_t len = (size_t)n;

            if (!name_set && seq == expect_seq) {
                const char prefix[] = "NAME:";
                if (len >= sizeof(prefix)-1 && memcmp(payload, prefix, sizeof(prefix)-1) == 0) {
                    size_t i = sizeof(prefix)-1, j = 0;
                    while (i < len && payload[i] != '\n' && j+1 < sizeof(out_name)) out_name[j++] = (char)payload[i++];
                    out_name[j] = 0;
                    if (j == 0) snprintf(out_name, sizeof(out_name), "received.bin");
                    name_set = true;
                    out_fd = open(out_name, O_CREAT | O_TRUNC | O_WRONLY, 0644);
                    if (out_fd < 0) { perror("open output"); exit(1); }
                    size_t consumed = i + (i < len && payload[i]=='\n' ? 1 : 0);
                    size_t rem = (consumed <= len) ? (len - consumed) : 0;
                    if (rem) {
                        if ((size_t)write(out_fd, payload + consumed, rem) != rem) { perror("write"); exit(1); }
                        expect_seq += (uint32_t)len;
                    } else {
                        expect_seq += (uint32_t)len;
                    }
                } else {
                    snprintf(out_name, sizeof(out_name), "received.bin");
                    name_set = true;
                    out_fd = open(out_name, O_CREAT | O_TRUNC | O_WRONLY, 0644);
                    if (out_fd < 0) { perror("open output"); exit(1); }
                    if ((size_t)write(out_fd, payload, len) != len) { perror("write"); exit(1); }
                    expect_seq += (uint32_t)len;
                }
            } else {
                uint32_t idx = (seq / SHAM_MSS_DATA) % (uint32_t)MAX_SLOTS;
                if (!slots[idx].used) {
                    slots[idx].used = true;
                    slots[idx].seq = seq;
                    slots[idx].len = len;
                    memcpy(slots[idx].data, payload, len);
                    buffered += len;
                }
                while (1) {
                    uint32_t need_idx = (expect_seq / SHAM_MSS_DATA) % (uint32_t)MAX_SLOTS;
                    if (slots[need_idx].used && slots[need_idx].seq == expect_seq) {
                        if (!name_set) {
                            snprintf(out_name, sizeof(out_name), "received.bin");
                            name_set = true;
                            out_fd = open(out_name, O_CREAT | O_TRUNC | O_WRONLY, 0644);
                            if (out_fd < 0) { perror("open output"); exit(1); }
                        }
                        if ((size_t)write(out_fd, slots[need_idx].data, slots[need_idx].len) != slots[need_idx].len) {
                            perror("write"); exit(1);
                        }
                        buffered -= slots[need_idx].len;
                        expect_seq += (uint32_t)slots[need_idx].len;
                        slots[need_idx].used = false;
                    } else break;
                }
            }

            uint16_t adv = (uint16_t)((SHAM_RECV_BUF_CAP - buffered) > 0xFFFF ? 0xFFFF : (SHAM_RECV_BUF_CAP - buffered));
            sham_header_t ack = sham_make(srv_seq, expect_seq, SHAM_FLAG_ACK, adv);
            send_packet(s, peer, &ack, NULL, 0);
            logf_ts("SND ACK=%u WIN=%u", ack.ack_num, ack.window_size);
        }
    }

    if (out_fd >= 0) close(out_fd);

    if (out_name[0]) {
        unsigned char md5sum[MD5_DIGEST_LENGTH];
        unsigned char buf[4096]; ssize_t r;
        MD5_CTX ctx; MD5_Init(&ctx);
        int fd = open(out_name, O_RDONLY);
        if (fd >= 0) {
            while ((r = read(fd, buf, sizeof(buf))) > 0) MD5_Update(&ctx, buf, (size_t)r);
            close(fd);
            MD5_Final(md5sum, &ctx);
            char hex[MD5_DIGEST_LENGTH*2 + 1];
            static const char *hexch = "0123456789abcdef";
            for (int i = 0; i < MD5_DIGEST_LENGTH; ++i) { hex[2*i] = hexch[md5sum[i] >> 4]; hex[2*i+1] = hexch[md5sum[i] & 0xF]; }
            hex[MD5_DIGEST_LENGTH*2] = 0;
            printf("MD5: %s\n", hex);
            fflush(stdout);
        }
    }

    free(slots);
}

// -------- Chat mode -------
static long ms_since(const struct timeval *t) {
    struct timeval now; gettimeofday(&now, NULL);
    return (now.tv_sec - t->tv_sec) * 1000 + (now.tv_usec - t->tv_usec)/1000;
}

static void chat_loop_server(int s, struct sockaddr_in *peer,
                             uint32_t srv_isn, uint32_t cli_isn_next) {
    uint32_t srv_seq    = srv_isn + 1;
    uint32_t expect_seq = cli_isn_next;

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
            if (h.flags & SHAM_FLAG_ACK) {
                logf_ts("RCV ACK=%u", h.ack_num);
                if (pending && h.ack_num >= pend_seq + pend_len) {
                    pending = false;
                    if (has_queued) {
                        sham_header_t dh = sham_make(srv_seq, expect_seq, 0, SHAM_RECV_BUF_CAP);
                        memcpy(pend_data, queued_line, queued_len);
                        pend_len = queued_len; pend_seq = srv_seq;
                        send_packet(s, peer, &dh, pend_data, pend_len);
                        gettimeofday(&pend_sent_at, NULL);
                        logf_ts("SND DATA SEQ=%u LEN=%zu", dh.seq_num, pend_len);
                        srv_seq += (uint32_t)pend_len;
                        pending = true; has_queued = false;
                    }
                }
            }

            if (h.flags & SHAM_FLAG_FIN) {
                logf_ts("RCV FIN SEQ=%u", h.seq_num);
                sham_header_t ack = sham_make(srv_seq, h.seq_num + 1, SHAM_FLAG_ACK, SHAM_RECV_BUF_CAP);
                send_packet(s, &from, &ack, NULL, 0);
                logf_ts("SND ACK=%u", ack.ack_num);
                uint32_t srv_ack_next = h.seq_num + 1;
                four_way_close_server(s, &from, &srv_seq, &srv_ack_next, true);
                break;
            }

            if (n > 0) {
                logf_ts("RCV DATA SEQ=%u LEN=%zd", h.seq_num, n);
                bool in_order = (h.seq_num == expect_seq);

                if (in_order && n == 5 && memcmp(payload, "/quit", 5) == 0) {
                    expect_seq += (uint32_t)n;
                    sham_header_t ack = sham_make(srv_seq, expect_seq, SHAM_FLAG_ACK, SHAM_RECV_BUF_CAP);
                    send_packet(s, peer, &ack, NULL, 0);
                    logf_ts("SND ACK=%u WIN=%u", ack.ack_num, ack.window_size);

                    uint32_t srv_ack_next = expect_seq;
                    four_way_close_server(s, peer, &srv_seq, &srv_ack_next, false);
                    break;
                }

                if (in_order) {
                    printf("Client: %.*s\n", (int)n, payload); fflush(stdout);
                    expect_seq += (uint32_t)n;
                }

                sham_header_t ack = sham_make(srv_seq, expect_seq, SHAM_FLAG_ACK, SHAM_RECV_BUF_CAP);
                send_packet(s, peer, &ack, NULL, 0);
                logf_ts("SND ACK=%u WIN=%u", ack.ack_num, ack.window_size);

                // if (in_order) { printf("You: "); fflush(stdout); }

                if (n == 5 && memcmp(payload, "/quit", 5) == 0) {
                    uint32_t srv_ack_next = expect_seq;
                    sham_header_t fin = sham_make(srv_seq++, expect_seq, SHAM_FLAG_FIN, SHAM_RECV_BUF_CAP);
                    send_packet(s, peer, &fin, NULL, 0);
                    logf_ts("SND FIN SEQ=%u", fin.seq_num);
                    four_way_close_server(s, peer, &srv_seq, &srv_ack_next, false);
                    break;
                }
                // printf("You: "); fflush(stdout);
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
                sham_header_t fin = sham_make(srv_seq++, expect_seq, SHAM_FLAG_FIN, SHAM_RECV_BUF_CAP);
                send_packet(s, peer, &fin, NULL, 0);
                logf_ts("SND FIN SEQ=%u", fin.seq_num);
                uint32_t srv_ack_next = expect_seq;
                four_way_close_server(s, peer, &srv_seq, &srv_ack_next, false);
                break;
            }

            if (!pending) {
                printf("You: %.*s\n", (int)len, line); fflush(stdout);
                sham_header_t dh = sham_make(srv_seq, expect_seq, 0, SHAM_RECV_BUF_CAP);
                memcpy(pend_data, line, len);
                pend_len = len; pend_seq = srv_seq;
                send_packet(s, peer, &dh, pend_data, pend_len);
                gettimeofday(&pend_sent_at, NULL);
                logf_ts("SND DATA SEQ=%u LEN=%zu", dh.seq_num, pend_len);
                srv_seq += (uint32_t)pend_len;
                pending = true;
                // printf("You: "); fflush(stdout);
            } else {
                memcpy(queued_line, line, len); queued_len = len; has_queued = true;
            }
        }
    }
}

// -------- CLI parsing & main------------
static void usage_and_exit(void) {
    fprintf(stderr, "Usage:\n  ./server <port> [--chat] [loss_rate]\n");
    exit(1);
}

int main(int argc, char **argv) {
    if (argc < 2) usage_and_exit();

    uint16_t port = 0; bool chat = false; g_loss_rate = 0.0;

    char *end = NULL;
    long p = strtol(argv[1], &end, 10);
    if (!argv[1][0] || *end || p <= 0 || p > 65535) usage_and_exit();
    port = (uint16_t)p;

    if (argc >= 3 && strcmp(argv[2], "--chat") == 0) {
        chat = true;
        if (argc >= 4) g_loss_rate = atof(argv[3]);
    } else if (argc >= 3) {
        g_loss_rate = atof(argv[2]);
    }

    srand((unsigned)time(NULL));
    log_init("server_log.txt");

    int s = udp_socket_bind(port);
    logf_ts("SERVER READY ON %u", port);

    struct sockaddr_in peer; uint32_t srv_isn=0, cli_isn_next=0, srv_ack_next=0;
    three_way_handshake(s, &peer, &srv_isn, &cli_isn_next, &srv_ack_next);

    if (chat) {
        chat_loop_server(s, &peer, srv_isn, cli_isn_next);
    } else {
        uint32_t srv_seq_tmp = srv_isn + 1;
        file_receive_loop(s, &peer, srv_isn, cli_isn_next, &srv_seq_tmp);
    }

    log_close();
    return 0;
}
// ############## LLM Generated Code Ends ##############
