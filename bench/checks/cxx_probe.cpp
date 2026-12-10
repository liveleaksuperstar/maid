#include <iostream>
#include <vector>
#include <map>
#include <string>
#include <algorithm>
int main(int argc, char** argv){ std::map<std::string,int> m; std::vector<std::string> v(argv, argv+argc);
 for(auto&s: v) m[s]++; std::sort(v.begin(), v.end()); for(auto&[k,c]: m) std::cout<<k<<" "<<c<<"\n"; return 0;}
