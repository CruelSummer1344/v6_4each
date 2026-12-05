# SendtoRedirect 32-bit Hook (Route C Hybrid)

Rewrites ONLY `ws2_32!sendto` / `ws2_32!WSASendTo` (including `wsock32` ordinal 20 forwarding) inside 32-bit legacy games when `dst == 255.255.255.255` and `dport` is in the discovery whitelist (`6112`, `27015-27020`, `34987`), redirecting it to `10.66.255.255` (configurable via `V6LAN_BCAST_IP`).

## Build (32-bit MinGW or MSVC x86)
- MSYS2 mingw32:
  `i686-w64-mingw32-gcc -shared -O2 sendto_hook.c -o sendto_redirect32.dll -lws2_32 -s`
- MSVC x86 Native Tools:
  `cl /LD /O2 sendto_hook.c ws2_32.lib /Fe:sendto_redirect32.dll`
