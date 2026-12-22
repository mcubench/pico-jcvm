// reads lines: "<name> <n_hex> <e_hex> <lfdbh_hex> <sig_hex>" and prints dap_verify result
#include "gp_dap.hpp"
#include <cstdio>
#include <string>
#include <vector>
#include <iostream>
#include <sstream>
static std::vector<uint8_t> hx(const std::string &s){std::vector<uint8_t> v;for(size_t i=0;i+1<s.size();i+=2)v.push_back((uint8_t)std::stoi(s.substr(i,2),nullptr,16));return v;}
int main(){std::string line;while(std::getline(std::cin,line)){std::istringstream is(line);std::string name,n,e,h,s;is>>name>>n>>e>>h>>s;
 auto N=hx(n),E=hx(e),H=hx(h),S=hx(s);
 // build PUT KEY data and parse through the real parser
 std::vector<uint8_t> pk{0x73,0xa1,0x81,(uint8_t)N.size()};pk.insert(pk.end(),N.begin(),N.end());pk.push_back(0xa0);pk.push_back((uint8_t)E.size());pk.insert(pk.end(),E.begin(),E.end());pk.push_back(0);
 gp::RsaPublicKey k; bool parsed=gp::parse_rsa_put_key(pk.data(),pk.size(),k);
 bool ok=parsed&&gp::dap_verify(k,H.data(),H.size(),S.data(),S.size());
 std::printf("%-40s putkey=%d verify=%s\n",name.c_str(),parsed,ok?"ACCEPT":"reject");}}
