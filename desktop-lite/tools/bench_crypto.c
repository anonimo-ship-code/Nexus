/* SPDX-License-Identifier: CC0-1.0 */
/* Benchmark + techos de recursos: imprime ms/op; CI comprueva tamaños/RSS. */
#include "nexus_lite/crypto.h"
#include <stdio.h>
#include <string.h>
#include <time.h>
static double now_ms(void){ struct timespec ts; timespec_get(&ts,TIME_UTC); return ts.tv_sec*1000.0+ts.tv_nsec/1e6; }
int main(void){
  uint8_t seed[32]={1}, pk[32], sig[64], out[64], scalar[32]={2}, pub[32];
  const char *msg="nexus-lite-bench";
  if(nl_ed25519_public_from_seed(pk,seed)!=NL_OK) return 1;
  if(nl_x25519_base(pub,scalar)!=NL_OK) return 1;
  struct { const char *name; int iters; } rows[]={{"sha512-64k",200},{"hkdf-sha512-240",200},{"x25519",50},{"ed25519-sign",50},{"ed25519-verify",50}};
  for(unsigned r=0;r<sizeof(rows)/sizeof(rows[0]);r++){
    double t0=now_ms();
    for(int i=0;i<rows[r].iters;i++){
      if(r==0){ static uint8_t buf[65536]; nl_sha512(out,buf,sizeof buf); }
      else if(r==1){ uint8_t okm[240]; nl_hkdf_sha512(okm,sizeof okm,(const uint8_t*)msg,16,NULL,0,(const uint8_t*)"NEXUS/v3/bench",14); }
      else if(r==2){ uint8_t s[32]; nl_x25519(s,scalar,pub); }
      else if(r==3){ nl_ed25519_sign(sig,seed,(const uint8_t*)msg,16); }
      else { nl_ed25519_verify(pk,(const uint8_t*)msg,16,sig); }
    }
    printf("%s %.3f ms/op\n",rows[r].name,(now_ms()-t0)/rows[r].iters);
  }
  { static uint8_t ek[NL_MLKEM1024_PUBLIC_BYTES], dk[NL_MLKEM1024_PRIVATE_BYTES];
    static uint8_t ct[NL_MLKEM1024_CIPHERTEXT_BYTES]; uint8_t ss[32], coins[64]={3}, m[32]={4};
    double t0;
    t0=now_ms(); for(int i=0;i<50;i++) nl_mlkem1024_keypair_from_coins(ek,dk,coins);
    printf("mlkem1024-keygen %.3f ms/op\n",(now_ms()-t0)/50);
    t0=now_ms(); for(int i=0;i<50;i++) nl_mlkem1024_encaps_with_coins(ct,ss,ek,m);
    printf("mlkem1024-encaps %.3f ms/op\n",(now_ms()-t0)/50);
    t0=now_ms(); for(int i=0;i<50;i++) nl_mlkem1024_decaps(ss,dk,ct);
    printf("mlkem1024-decaps %.3f ms/op\n",(now_ms()-t0)/50); }
  { uint8_t key[64]={5}, nonce[64]={6}, aad[64]={7}, pt[35]={8}, out[128], dec[64]; size_t olen=0; double t0;
    t0=now_ms(); for(int i=0;i<200;i++) nl_kalyna512_kgcm_encrypt(out,sizeof out,&olen,key,nonce,aad,64,pt,35);
    printf("kalyna512-kgcm-enc-35b %.3f ms/op\n",(now_ms()-t0)/200);
    t0=now_ms(); for(int i=0;i<200;i++) nl_kalyna512_kgcm_decrypt(dec,sizeof dec,&olen,key,nonce,aad,64,out,128);
    printf("kalyna512-kgcm-dec-35b %.3f ms/op\n",(now_ms()-t0)/200); }
  return 0;
}
