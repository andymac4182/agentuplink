// Packet link simulator: one TUN device per node, routed by the last octet of
// 10.77.0.X. Every ordered pair has its own delay queue; every node has its
// own egress rate and tail-drop buffer; loss is independent per packet.
// usage: mesh-link nodes oneway_us loss_ppm rate_mbit buffer_us seed name
// SIGUSR1 toggles a blackout (all packets dropped). SIGTERM prints counters.
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <fcntl.h>
#include <signal.h>
#include <stdint.h>
#include <errno.h>
#include <inttypes.h>
#include <time.h>
#include <pthread.h>
#include <stdatomic.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <linux/futex.h>
#include <linux/if.h>
#include <linux/if_tun.h>
#define MAXN 16
#define RING (1u<<17)
// Preserve both the original packet limit and the 192 MiB per-link payload
// budget. One TUN read is an IP packet (no PI, virtio headers or GSO).
#define QUEUE_BYTES (RING*1536u)
static uint8_t input[MAXN][UINT16_MAX+1u]; // full IPv4 packet plus a sentinel
typedef struct { uint64_t due; uint32_t len; uint32_t off; } ent;
typedef struct { ent *e; uint8_t *buf; _Atomic uint32_t head, tail; uint32_t next; } ring;
static int n, fds[MAXN]; static ring r[MAXN][MAXN];
static uint64_t delay_ns, buffer_ns, loss_ppm; static double ns_per_byte; static uint64_t seed;
static _Atomic int blackout, stop; static _Atomic uint32_t wake[MAXN];
static _Atomic uint64_t pk[MAXN], by[MAXN], lost[MAXN], full[MAXN], werr[MAXN], late[MAXN];
static _Atomic uint64_t lost_bytes[MAXN], full_bytes[MAXN], werr_bytes[MAXN];
static _Atomic uint64_t invalid[MAXN], invalid_bytes[MAXN], overflow[MAXN], overflow_bytes[MAXN];
static uint32_t largest[MAXN];

// One producer and one consumer. The producer alone writes payloads and
// descriptors. Publishing tail after write() releases a contiguous extent.
// A stale tail can only underestimate the space available.
static int enqueue(ring *q, const uint8_t *p, uint32_t len, uint64_t due) {
    uint32_t head=q->head, tail=q->tail, pos=q->next;
    if (head-tail>=RING) return 0;
    if (head==tail) {
        if (len>QUEUE_BYTES-pos) pos=0;
    } else {
        uint32_t first=q->e[tail&(RING-1)].off;
        if (pos<=first) {
            if (len>first-pos) return 0;
        } else if (len>QUEUE_BYTES-pos) {
            if (len>first) return 0;
            pos=0;
        }
    }
    memcpy(q->buf+pos,p,len);
    q->e[head&(RING-1)]=(ent){due,len,pos};
    q->next=pos+len;
    q->head=head+1;
    return 1;
}

static int destination(int s, const uint8_t *p, uint32_t len) {
    if (!len || p[0]>>4!=4) return -1;
    // IFF_NO_PI omits TUN's truncation flag. Reject truncated reads and
    // unexpected offload frames before they can pollute the measurement.
    uint32_t header=(p[0]&15u)*4;
    if (header<20 || header>len || len!=((uint32_t)p[2]<<8|p[3])) {
        invalid[s]++;
        invalid_bytes[s]+=len;
        return -1;
    }
    int d=p[19]-1;
    if (p[16]!=10 || d<0 || d>=n || d==s) return -1;
    if (largest[s]<len) largest[s]=len;
    return d;
}
static uint64_t now(void){struct timespec t;clock_gettime(CLOCK_MONOTONIC,&t);return t.tv_sec*1000000000ull+t.tv_nsec;}
static uint64_t xs(uint64_t*s){uint64_t x=*s;x^=x<<13;x^=x>>7;x^=x<<17;return *s=x;}
static void*reader(void*a){int s=(intptr_t)a;uint8_t *p=input[s];uint64_t rng=seed*7919+s*104729+88172645463325252ull;uint64_t free_at=0;
 while(!stop){ssize_t l=read(fds[s],p,sizeof input[s]);
  if(l<0 && errno==EINTR)continue;
  if(l<=0){perror("tun read");_exit(1);}
  int d=destination(s,p,(uint32_t)l);if(d<0)continue;
  pk[s]++;by[s]+=l;uint64_t t=now();if(free_at<t)free_at=t;
  if(blackout){lost[s]++;lost_bytes[s]+=l;continue;}
  if(ns_per_byte>0){if(free_at-t>buffer_ns){full[s]++;full_bytes[s]+=l;continue;}free_at+=(uint64_t)(l*ns_per_byte);}
  if(loss_ppm&&xs(&rng)%1000000<loss_ppm){lost[s]++;lost_bytes[s]+=l;continue;}
  if(!enqueue(&r[s][d],p,(uint32_t)l,free_at+delay_ns)){overflow[s]++;overflow_bytes[s]+=l;continue;}
  if(atomic_exchange(&wake[d],1)==0)syscall(SYS_futex,&wake[d],FUTEX_WAKE_PRIVATE,1,0,0,0);
 }return 0;}
static void*writer(void*a){int d=(intptr_t)a;prctl(PR_SET_TIMERSLACK,1000);
 while(!stop){atomic_store(&wake[d],0);uint64_t best=~0ull;int bs=-1;
  for(int s=0;s<n;s++){ring*q=&r[s][d];if(q->head!=q->tail){uint64_t u=q->e[q->tail&(RING-1)].due;if(u<best){best=u;bs=s;}}}
  uint64_t t=now();
  if(bs<0){struct timespec ts={0,50000000};syscall(SYS_futex,&wake[d],FUTEX_WAIT_PRIVATE,0,&ts,0,0);continue;}
  if(best>t){uint64_t w=best-t;if(w>30000){struct timespec ts={0,(long)(w>50000000?50000000:w-20000)};
     // a packet from another source may be due sooner, so sleep on the futex
     if(n>2)syscall(SYS_futex,&wake[d],FUTEX_WAIT_PRIVATE,0,&ts,0,0);else nanosleep(&ts,0);}continue;}
  if(t-best>1000000)late[d]++;
  ring*q=&r[bs][d];uint32_t tail=q->tail;ent e=q->e[tail&(RING-1)];
  if(write(fds[d],q->buf+e.off,e.len)!=e.len){werr[d]++;werr_bytes[d]+=e.len;}
  q->tail=tail+1;
 }return 0;}
static void term(int s){(void)s;stop=1;}
static void usr(int s){(void)s;blackout=!blackout;}
int main(int c,char**v){if(c<8)return 1;n=atoi(v[1]);delay_ns=atoll(v[2])*1000;loss_ppm=atoll(v[3]);double m=atof(v[4]);ns_per_byte=m>0?8000.0/m:0;buffer_ns=atoll(v[5])*1000;seed=atoll(v[6])+1;
 if(n<2 || n>MAXN)return 1;
 for(int i=0;i<n;i++){fds[i]=open("/dev/net/tun",O_RDWR);struct ifreq f={0};f.ifr_flags=IFF_TUN|IFF_NO_PI;snprintf(f.ifr_name,IFNAMSIZ,"%s%d",v[7],i);if(ioctl(fds[i],TUNSETIFF,&f)<0){perror("tun");return 1;}}
 for(int i=0;i<n;i++)for(int j=0;j<n;j++)if(i!=j){r[i][j].e=calloc(RING,sizeof(ent));r[i][j].buf=malloc(QUEUE_BYTES);if(!r[i][j].buf||!r[i][j].e)return 1;}
 signal(SIGTERM,term);signal(SIGINT,term);signal(SIGUSR1,usr);
 pthread_t readers[MAXN],writers[MAXN];
 for(intptr_t i=0;i<n;i++)if(pthread_create(&readers[i],0,reader,(void*)i)||pthread_create(&writers[i],0,writer,(void*)i))return 1;
 puts("ready");fflush(stdout);while(!stop)usleep(20000);
 // A reader can be blocked on an idle TUN. Cancel at read(), then wait for
 // all counter updates before emitting the final packet and byte pairs.
 for(int i=0;i<n;i++)pthread_cancel(readers[i]);
 for(int i=0;i<n;i++){pthread_join(readers[i],0);pthread_join(writers[i],0);}
 for(int i=0;i<n;i++)printf(
   "{\"node\":%d,\"packets\":%"PRIu64",\"bytes\":%"PRIu64",\"max_packet_bytes\":%u,"
   "\"lost\":%"PRIu64",\"lost_bytes\":%"PRIu64",\"buffer_drops\":%"PRIu64",\"buffer_drop_bytes\":%"PRIu64","
   "\"queue_drops\":%"PRIu64",\"queue_drop_bytes\":%"PRIu64",\"invalid_packets\":%"PRIu64",\"invalid_read_bytes\":%"PRIu64","
   "\"write_errors\":%"PRIu64",\"write_error_bytes\":%"PRIu64",\"late\":%"PRIu64"}\n",
   i,pk[i],by[i],largest[i],lost[i],lost_bytes[i],full[i],full_bytes[i],overflow[i],overflow_bytes[i],
   invalid[i],invalid_bytes[i],werr[i],werr_bytes[i],late[i]);
 fflush(stdout);_exit(0);}
