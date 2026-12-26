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
#define PKT 1536
typedef struct { uint64_t due; uint32_t len; uint32_t off; } ent;
typedef struct { ent *e; uint8_t *buf; _Atomic uint32_t head, tail; } ring; // single producer, single consumer
static int n, fds[MAXN]; static ring r[MAXN][MAXN];
static uint64_t delay_ns, buffer_ns, loss_ppm; static double ns_per_byte; static uint64_t seed;
static _Atomic int blackout, stop; static _Atomic uint32_t wake[MAXN];
static _Atomic uint64_t pk[MAXN], by[MAXN], lost[MAXN], full[MAXN], werr[MAXN], late[MAXN];
static uint64_t now(void){struct timespec t;clock_gettime(CLOCK_MONOTONIC,&t);return t.tv_sec*1000000000ull+t.tv_nsec;}
static uint64_t xs(uint64_t*s){uint64_t x=*s;x^=x<<13;x^=x>>7;x^=x<<17;return *s=x;}
static void*reader(void*a){int s=(intptr_t)a;uint8_t p[PKT*2];uint64_t rng=seed*7919+s*104729+88172645463325252ull;uint64_t free_at=0;
 while(!stop){int l=read(fds[s],p,sizeof p);if(l<20||(p[0]>>4)!=4||l>PKT)continue;int d=p[19]-1;if(p[16]!=10||d<0||d>=n||d==s)continue;
  pk[s]++;by[s]+=l;uint64_t t=now();if(free_at<t)free_at=t;
  if(blackout){lost[s]++;continue;}
  if(ns_per_byte>0){if(free_at-t>buffer_ns){full[s]++;continue;}free_at+=(uint64_t)(l*ns_per_byte);}
  if(loss_ppm&&xs(&rng)%1000000<loss_ppm){lost[s]++;continue;}
  ring*q=&r[s][d];uint32_t h=q->head;if(h-q->tail>=RING){full[s]++;continue;}
  uint32_t i=h&(RING-1);memcpy(q->buf+(size_t)i*PKT,p,l);q->e[i].len=l;q->e[i].due=free_at+delay_ns;q->head=h+1;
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
  ring*q=&r[bs][d];uint32_t i=q->tail&(RING-1);if(write(fds[d],q->buf+(size_t)i*PKT,q->e[i].len)<0)werr[d]++;q->tail=q->tail+1;
 }return 0;}
static void term(int s){stop=1;}static void usr(int s){blackout=!blackout;}
int main(int c,char**v){if(c<8)return 1;n=atoi(v[1]);delay_ns=atoll(v[2])*1000;loss_ppm=atoll(v[3]);double m=atof(v[4]);ns_per_byte=m>0?8000.0/m:0;buffer_ns=atoll(v[5])*1000;seed=atoll(v[6])+1;
 for(int i=0;i<n;i++){fds[i]=open("/dev/net/tun",O_RDWR);struct ifreq f={0};f.ifr_flags=IFF_TUN|IFF_NO_PI;snprintf(f.ifr_name,IFNAMSIZ,"%s%d",v[7],i);if(ioctl(fds[i],TUNSETIFF,&f)<0){perror("tun");return 1;}}
 for(int i=0;i<n;i++)for(int j=0;j<n;j++)if(i!=j){r[i][j].e=calloc(RING,sizeof(ent));r[i][j].buf=malloc((size_t)RING*PKT);if(!r[i][j].buf)return 1;}
 signal(SIGTERM,term);signal(SIGINT,term);signal(SIGUSR1,usr);
 pthread_t t;for(intptr_t i=0;i<n;i++){pthread_create(&t,0,reader,(void*)i);pthread_create(&t,0,writer,(void*)i);}
 puts("ready");fflush(stdout);while(!stop)usleep(20000);
 for(int i=0;i<n;i++)printf("{\"node\":%d,\"packets\":%lu,\"bytes\":%lu,\"lost\":%lu,\"buffer_drops\":%lu,\"write_errors\":%lu,\"late\":%lu}\n",i,pk[i],by[i],lost[i],full[i],werr[i],late[i]);
 fflush(stdout);_exit(0);}
