int main_anti(int,char**),main_crypto(int,char**),main_fields(int,char**),main_flow(int,char**),main_globals(int,char**),main_hashes(int,char**),main_inject(int,char**),main_sample(int,char**),main_shared(int,char**),main_switch(int,char**),main_vm(int,char**);
int main(int c,char**v){int r=0;
 r+=main_anti(c,v);
 r+=main_crypto(c,v);
 r+=main_fields(c,v);
 r+=main_flow(c,v);
 r+=main_globals(c,v);
 r+=main_hashes(c,v);
 r+=main_inject(c,v);
 r+=main_sample(c,v);
 r+=main_shared(c,v);
 r+=main_switch(c,v);
 r+=main_vm(c,v);
return r;}
