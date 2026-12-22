/* v1.9 模糊测试：随机畸形 netlink/DNS/IP 包 + 合法 IPv6/TCP/EDNS
 * 变异海量喂入，ASAN/UBSAN 构建运行（run_all.sh）。真机 SIGSEGV
 * 模拟未覆盖路径在此补齐。 */
#define UNIT_TEST 1
#include "../src/engine.c"
static uint32_t rs=987654321u;
static uint32_t rnd(void){rs^=rs<<13;rs^=rs>>17;rs^=rs<<5;return rs;}
static size_t build_query(uint8_t*b,const char*name,uint16_t qt,int edns){
 memset(b,0,1024);b[0]=0x12;b[1]=0x34;b[2]=1;b[5]=1;if(edns)b[11]=1;
 size_t pos=12;const char*p=name;
 while(*p){const char*d=strchr(p,'.');size_t lab=d?(size_t)(d-p):strlen(p);b[pos++]=lab;memcpy(b+pos,p,lab);pos+=lab;if(!d)break;p=d+1;}
 b[pos++]=0;b[pos++]=qt>>8;b[pos++]=qt&255;b[pos++]=0;b[pos++]=1;
 if(edns){b[pos++]=0;b[pos++]=0;b[pos++]=41;b[pos++]=0x10;b[pos++]=0;b[pos++]=0;b[pos++]=0;b[pos++]=0;b[pos++]=0;b[pos++]=0;b[pos++]=0;}
 return pos;
}
static size_t wrap6(uint8_t*out,const uint8_t*dns,size_t dl,int tcp){
 memset(out,0,2048);out[0]=0x60;size_t l4=(tcp?20:8)+dl;
 out[4]=l4>>8;out[5]=l4&255;out[6]=tcp?6:17;out[7]=64;
 out[8]=0x20;out[9]=1;out[23]=1;out[24]=0x20;out[25]=1;out[39]=2;
 uint8_t*u=out+40;
 if(tcp){u[0]=0x30;u[1]=0x39;u[2]=0;u[3]=53;u[12]=0x50;memcpy(u+20,dns,dl);}
 else{u[0]=0x30;u[1]=0x39;u[2]=0;u[3]=53;size_t ul=8+dl;u[4]=ul>>8;u[5]=ul&255;memcpy(u+8,dns,dl);}
 return 40+l4;
}
static size_t wrap_nl(uint8_t*out,const uint8_t*pkt,size_t pl){
 memset(out,0,4096);
 struct nlmsghdr*h=(void*)out;h->nlmsg_type=(NFNL_SUBSYS_QUEUE<<8)|NFQNL_MSG_PACKET;
 struct nfgenmsg*g=(void*)(out+sizeof(*h));g->nfgen_family=AF_INET;g->version=NFNETLINK_V0;g->res_id=htons(42137);
 size_t off=sizeof(*h)+sizeof(*g);
 struct nfqnl_msg_packet_hdr ph;memset(&ph,0,sizeof(ph));ph.packet_id=htonl(42);ph.hw_protocol=htons(0x800);
 nl_add_attr(out,4096,&off,NFQA_PACKET_HDR,&ph,sizeof(ph));
 uint32_t uid=htonl(10123);nl_add_attr(out,4096,&off,NFQA_UID,&uid,4);
 uint32_t gid=htonl(10123);nl_add_attr(out,4096,&off,NFQA_GID,&gid,4);
 nl_add_attr(out,4096,&off,NFQA_PAYLOAD,pkt,pl);
 h->nlmsg_len=off;return off;
}
int main(int argc,char**argv){ long iters=argc>1?atol(argv[1]):500000; const char*rules_path=argc>2?argv[2]:"module/seed_rules.txt";
 Daemon*d=calloc(1,sizeof(Daemon));snprintf(d->data_dir,sizeof(d->data_dir),"/tmp/ml_fuzz_data");snprintf(g_data_dir,sizeof(g_data_dir),"%s",d->data_dir);mkdir(d->data_dir,0755);
 d->nl_sock=open("/dev/null",O_RDWR);d->raw4=socket(AF_INET,SOCK_DGRAM,0);d->raw6=socket(AF_INET6,SOCK_DGRAM,0);
 d->started=time(NULL);g_started_at=d->started;rules_init(&d->rules);config_defaults(&d->cfg);d->cfg.log_enabled=1;
 if(rules_load_file(&d->rules,rules_path,NULL)!=0){printf("FUZZ SKIP rules\n");return 1;}
 rules_add_tencent_ad(&d->rules);d->have_rules=1;
 /* enable log path */
 daemon_load_all(d);
 const char*names[]={"gdt.qq.com","ads.example.com","www.google.com","mp.weixin.qq.com","a.b.c.d.e.f.g.h.example.org","x.y.pglstatp-toutiao.com"};
 uint8_t dns[1024],pkt[2048],nl[4096];
 for(long i=0;i<iters;i++){
  int kind=rnd()%12;size_t pl=0;
  if(kind<3){size_t dl=build_query(dns,names[rnd()%6],(uint16_t[]){1,28,65,64,16,255}[rnd()%6],rnd()%2);
   if(kind==0){struct in_addr s,dd;inet_pton(AF_INET,"10.0.0.2",&s);inet_pton(AF_INET,"8.8.8.8",&dd);pl=build_ipv4_udp(s,dd,12345,53,dns,dl,pkt,sizeof(pkt));}
   else if(kind==1)pl=wrap6(pkt,dns,dl,0);
   else{uint8_t td[1026];td[0]=dl>>8;td[1]=dl&255;memcpy(td+2,dns,dl);pl=wrap6(pkt,td,dl+2,1);}
  }else if(kind<6){size_t dl=build_query(dns,names[rnd()%6],1,rnd()%2);pl=wrap6(pkt,dns,dl,rnd()%2);
   for(int m=0;m<16;m++)pkt[rnd()%pl]=rnd()&255;
   if(rnd()%2)pl=rnd()%pl;
  }else if(kind<8){pl=rnd()%700;for(size_t k=0;k<pl;k++)pkt[k]=rnd()&255;}
  else if(kind<10){size_t dl=build_query(dns,names[rnd()%6],28,1);pl=wrap6(pkt,dns,dl,0);size_t nl_len=wrap_nl(nl,pkt,pl);
   for(int m=0;m<12;m++)nl[rnd()%nl_len]=rnd()&255;
   process_nl_buffer(d,nl,rnd()%3?nl_len:(nl_len?rnd()%nl_len:0));continue;
  }else if(kind==10){daemon_write_state(d);continue;}
  else{char dom[128];snprintf(dom,sizeof(dom),"r%u.gdt.qq.com",rnd());cache_put_ex(&d->cache,dom,1,"gdt.qq.com");top_add(&d->top,dom,1);continue;}
  handle_packet(d,(uint32_t)i+1,pkt,pl,10123,1);
  if(i%200000==0){daemon_write_state(d);printf("i=%ld q=%ld b=%ld a=%ld e=%ld\n",i,d->stat_queries,d->stat_blocked,d->stat_allowed,d->stat_errors);}
 }
 printf("FUZZ DONE q=%ld b=%ld a=%ld e=%ld\n",d->stat_queries,d->stat_blocked,d->stat_allowed,d->stat_errors);
 return 0;
}
