import urllib.request,re
src=["https://raw.githubusercontent.com/morpheusadam/v2ray-config/main/subs/bundles/iran.txt","https://raw.githubusercontent.com/0xRadikal/Free-v2ray-Configs/main/iran/configs.txt","https://raw.githubusercontent.com/morpheusadam/v2ray-config/main/subs/bundles/top.txt","https://raw.githubusercontent.com/CNT-Cafe/Public-Configs/main/%E2%9C%A7%20Public%20Configs","https://raw.githubusercontent.com/morpheusadam/v2ray-config/main/subs/bundles/verified-iran.txt","https://raw.githubusercontent.com/0xRadikal/Free-v2ray-Configs/main/top100.txt"]
seen=[];s=set()
for u in src:
 try:d=urllib.request.urlopen(u,timeout=30).read().decode(errors='ignore')
 except:continue
 for l in d.splitlines():
  l=l.strip()
  if re.match(r'(vless|vmess|trojan|ss|hysteria2)://',l) and l not in s:
   s.add(l);seen.append(l)
open('sub.txt','w').write('#profile-title: SAVAGE VPN\n#profile-update-interval: 1\n'+'\n'.join(seen[:100])+'\n')
print(len(seen[:100]))
