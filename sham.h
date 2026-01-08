// ############## LLM Generated Code Begins ##############
#ifndef SHAM_H
#define SHAM_H

#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include <arpa/inet.h>

#define SHAM_FLAG_SYN 0x1
#define SHAM_FLAG_ACK 0x2
#define SHAM_FLAG_FIN 0x4

#define SHAM_MSS_DATA 1024

#define SHAM_HDR_LEN 12

#define SHAM_SND_WIN_PKTS 10

#define SHAM_RTO_MS 500

#define SHAM_RECV_BUF_CAP 65535

typedef struct sham_header {
    uint32_t seq_num;
    uint32_t ack_num;
    uint16_t flags;
    uint16_t window_size;
} sham_header_t;

static inline void sham_pack(const sham_header_t *h, uint8_t *out12) {
    uint32_t s = htonl(h->seq_num);
    uint32_t a = htonl(h->ack_num);
    uint16_t f = htons(h->flags);
    uint16_t w = htons(h->window_size);
    memcpy(out12 + 0,  &s, 4);
    memcpy(out12 + 4,  &a, 4);
    memcpy(out12 + 8,  &f, 2);
    memcpy(out12 + 10, &w, 2);
}

static inline void sham_unpack(const uint8_t *in12, sham_header_t *h) {
    uint32_t s, a; uint16_t f, w;
    memcpy(&s, in12 + 0, 4);
    memcpy(&a, in12 + 4, 4);
    memcpy(&f, in12 + 8, 2);
    memcpy(&w, in12 + 10, 2);
    h->seq_num     = ntohl(s);
    h->ack_num     = ntohl(a);
    h->flags       = ntohs(f);
    h->window_size = ntohs(w);
}

static inline sham_header_t sham_make(uint32_t seq, uint32_t ack, uint16_t flags, uint16_t win) {
    sham_header_t h; h.seq_num = seq; h.ack_num = ack; h.flags = flags; h.window_size = win; return h;
}

#endif 
// ############## LLM Generated Code Ends ##############