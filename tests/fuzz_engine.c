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
 uint32_t indev=htonl(0);nl_add_attr(out,4096,&off,ML_NFQA_IFINDEX_INDEV,&indev,4);
 uint32_t outdev=htonl(7);nl_add_attr(out,4096,&off,ML_NFQA_IFINDEX_OUTDEV,&outdev,4);
 nl_add_attr(out,4096,&off,NFQA_PAYLOAD,pkt,pl);
 h->nlmsg_len=off;return off;
}

/* v3.3 deep fuzz vectors: TLS ClientHello to TCP 443, CNAME DNS
 * response from sport 53, both mutated/truncated before handling. */
static size_t wrap4(uint8_t*out,const char*dst_ip,int proto,uint16_t sport,uint16_t dport,const uint8_t*payload,size_t plen,uint8_t flags){
 memset(out,0,2048);size_t l4=(proto==IPPROTO_TCP?20:8);size_t total=20+l4+plen;
 out[0]=0x45;out[2]=total>>8;out[3]=total&255;out[8]=64;out[9]=proto;
 out[12]=10;out[15]=2;struct in_addr a;inet_pton(AF_INET,dst_ip,&a);memcpy(out+16,&a,4);
 uint8_t*u=out+20;u[0]=sport>>8;u[1]=sport&255;u[2]=dport>>8;u[3]=dport&255;
 if(proto==IPPROTO_TCP){u[10]=0x07;u[11]=0xd0;u[12]=0x50;u[13]=flags;memcpy(u+20,payload,plen);}
 else{size_t ul=8+plen;u[4]=ul>>8;u[5]=ul&255;memcpy(u+8,payload,plen);}
 return total;
}
static size_t build_hello(uint8_t*b,const char*sni,int ech){
 uint8_t ext[512];size_t el=0;
 if(sni){size_t nl=strlen(sni);ext[el++]=0;ext[el++]=0;ext[el++]=(5+nl)>>8;ext[el++]=(5+nl)&255;
  ext[el++]=(3+nl)>>8;ext[el++]=(3+nl)&255;ext[el++]=0;ext[el++]=nl>>8;ext[el++]=nl&255;
  memcpy(ext+el,sni,nl);el+=nl;}
 if(ech){ext[el++]=0xfe;ext[el++]=0x0d;ext[el++]=0;ext[el++]=4;ext[el++]=1;ext[el++]=2;ext[el++]=3;ext[el++]=4;}
 size_t pos=5;b[0]=22;b[1]=3;b[2]=1;b[pos++]=1;size_t hs_at=pos;pos+=3;size_t body=pos;
 b[pos++]=3;b[pos++]=3;for(int i=0;i<32;i++)b[pos++]=(uint8_t)i;
 b[pos++]=0;b[pos++]=0;b[pos++]=2;b[pos++]=0x13;b[pos++]=0x01;
 b[pos++]=1;b[pos++]=0;b[pos++]=el>>8;b[pos++]=el&255;memcpy(b+pos,ext,el);pos+=el;
 size_t hs=pos-body;b[hs_at]=hs>>16;b[hs_at+1]=hs>>8;b[hs_at+2]=hs&255;
 size_t rec=pos-5;b[3]=rec>>8;b[4]=rec&255;return pos;
}
static size_t build_cname_resp(uint8_t*b,const char*qname,const char*target){
 size_t pos=build_query(b,qname,1,0);b[2]=0x81;b[3]=0x80;b[7]=1;
 b[pos++]=0xc0;b[pos++]=0x0c;b[pos++]=0;b[pos++]=5;b[pos++]=0;b[pos++]=1;
 b[pos++]=0;b[pos++]=0;b[pos++]=0;b[pos++]=60;size_t rd_at=pos;pos+=2;size_t rd=pos;
 const char*p=target;while(*p){const char*d=strchr(p,'.');size_t lab=d?(size_t)(d-p):strlen(p);
  b[pos++]=(uint8_t)lab;memcpy(b+pos,p,lab);pos+=lab;if(!d)break;p=d+1;}
 b[pos++]=0;b[rd_at]=(pos-rd)>>8;b[rd_at+1]=(pos-rd)&255;return pos;
}
int main(int argc,char**argv){ long iters=argc>1?atol(argv[1]):500000; const char*rules_path=argc>2?argv[2]:"module/seed_rules.txt";
 Daemon*d=calloc(1,sizeof(Daemon));snprintf(d->data_dir,sizeof(d->data_dir),"/tmp/ml_fuzz_data");snprintf(g_data_dir,sizeof(g_data_dir),"%s",d->data_dir);mkdir(d->data_dir,0755);
 d->nl_sock=open("/dev/null",O_RDWR);d->raw4=socket(AF_INET,SOCK_DGRAM,0);d->raw6=socket(AF_INET6,SOCK_DGRAM,0);d->raw6tcp=-1;d->cfg.tcp_strict=1;
 d->started=time(NULL);g_started_at=d->started;rules_init(&d->rules);config_defaults(&d->cfg);d->cfg.log_enabled=1;
 if(rules_load_file(&d->rules,rules_path,NULL)!=0){printf("FUZZ SKIP rules\n");return 1;}
 rules_add_mp_ad(&d->rules);d->have_rules=1;
 /* enable log path */
 daemon_load_all(d);d->cfg.tcp_strict=1; /* exercise strict paths incl. zero-payload control segments */
 d->cfg.deep_mode=1;uidlist_add(&d->deep_uids,10123);rules_add_doh(&d->rules); /* v3.3 deep paths */
 const char*names[]={"gdt.qq.com","ads.example.com","www.google.com","mp.weixin.qq.com","a.b.c.d.e.f.g.h.example.org","x.y.pglstatp-toutiao.com"};
 uint8_t dns[1024],pkt[2048],nl[4096];
 for(long i=0;i<iters;i++){
  int kind=rnd()%14;size_t pl=0;
  if(kind<3){size_t dl=build_query(dns,names[rnd()%6],(uint16_t[]){1,28,65,64,16,255}[rnd()%6],rnd()%2);
   if(kind==0){struct in_addr s,dd;inet_pton(AF_INET,"10.0.0.2",&s);inet_pton(AF_INET,"8.8.8.8",&dd);pl=build_ipv4_udp(s,dd,12345,53,dns,dl,pkt,sizeof(pkt));}
   else if(kind==1){pl=wrap6(pkt,dns,dl,0);
    if(rnd()%2){pkt[8]=0xfe;pkt[9]=0x80;pkt[24]=0xfe;pkt[25]=0x80;} /* link-local src/dst: scope path */}
   else if(rnd()%4==0){pl=wrap6(pkt,dns,0,1);pkt[40+13]=(uint8_t[]){0x02,0x10,0x11,0x04}[rnd()%4];} /* zero-payload TCP control */
   else{uint8_t td[2048];size_t to=0;td[to++]=dl>>8;td[to++]=dl&255;memcpy(td+to,dns,dl);to+=dl;
    if(rnd()%2){size_t d2=build_query(dns,names[rnd()%6],1,0);td[to++]=d2>>8;td[to++]=d2&255;memcpy(td+to,dns,d2);to+=d2;} /* pipelined */
    pl=wrap6(pkt,td,to,1);pkt[40+13]=0x18;pkt[40+8]=0x11;pkt[40+9]=0x22;pkt[40+10]=0x33;pkt[40+11]=0x44;}
  }else if(kind<6){size_t dl=build_query(dns,names[rnd()%6],1,rnd()%2);pl=wrap6(pkt,dns,dl,rnd()%2);
   for(int m=0;m<16;m++)pkt[rnd()%pl]=rnd()&255;
   if(rnd()%2)pl=rnd()%pl;
  }else if(kind<8){pl=rnd()%700;for(size_t k=0;k<pl;k++)pkt[k]=rnd()&255;}
  else if(kind<10){size_t dl=build_query(dns,names[rnd()%6],28,1);pl=wrap6(pkt,dns,dl,0);size_t nl_len=wrap_nl(nl,pkt,pl);
   for(int m=0;m<12;m++)nl[rnd()%nl_len]=rnd()&255;
   process_nl_buffer(d,nl,rnd()%3?nl_len:(nl_len?rnd()%nl_len:0));continue;
  }else if(kind==12){size_t hl=build_hello(dns,names[rnd()%6],rnd()%2);
   const char*dsts[]={"93.184.216.34","1.1.1.1","8.8.8.8"};
   pl=wrap4(pkt,dsts[rnd()%3],IPPROTO_TCP,12345,443,dns,hl,0x18);
   for(int m=0;m<6;m++)pkt[40+rnd()%(pl-40)]=rnd()&255;
   if(rnd()%3==0)pl=40+rnd()%(pl-40);
  }else if(kind==13){size_t rl=build_cname_resp(dns,names[rnd()%6],names[rnd()%6]);
   if(rnd()%2)pl=wrap4(pkt,"10.0.0.2",IPPROTO_UDP,53,12345,dns,rl,0);
   else{uint8_t seg[1200];seg[0]=rl>>8;seg[1]=rl&255;memcpy(seg+2,dns,rl);
    pl=wrap4(pkt,"10.0.0.2",IPPROTO_TCP,53,12345,seg,rl+2,0x18);}
   for(int m=0;m<6;m++)pkt[28+rnd()%(pl-28)]=rnd()&255;
   if(rnd()%3==0)pl=28+rnd()%(pl-28);
  }else if(kind==10){daemon_write_state(d);continue;}
  else{char dom[128];snprintf(dom,sizeof(dom),"r%u.gdt.qq.com",rnd());cache_put_ex(&d->cache,dom,1,"gdt.qq.com");top_add(&d->top,dom,1);continue;}
  handle_packet(d,(uint32_t)i+1,pkt,pl,10123,1);
  if(i%200000==0){daemon_write_state(d);printf("i=%ld q=%ld b=%ld a=%ld e=%ld\n",i,d->stat_queries,d->stat_blocked,d->stat_allowed,d->stat_errors);}
 }
 printf("FUZZ DONE q=%ld b=%ld a=%ld e=%ld\n",d->stat_queries,d->stat_blocked,d->stat_allowed,d->stat_errors);
 return 0;
}
