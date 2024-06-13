chmod 777 ./autorun.sh
./autorun.sh


PcapPlusPlus Example Application
================================
https://pcapplusplus.github.io/api-docs/v23.09/

=================================

```
apt install tcpreplay

tcpreplay --topspeed -i enp7s0 "/home/njust/数据集/数据集调研/pcap/synthetic_attack/dataset/anonymized/full_anonymized/Sunday_2021-05-02_1206_adjusted.pcap"

```

# tcpreplay时的错误：Unable to send packet: Error with PF_PACKET send() [42]: Message too long (errno = 90)
原因MTU过小，pcap中包长过大，ip link show dev enp7s0查看网卡mtu：1500，使用editcap分包软件分pcap，用-s使得包长不超过1472
```
editcap -s 1472 "/home/njust/数据集/数据集调研/pcap/synthetic_attack/dataset/anonymized/full_anonymized/Sunday_2021-05-02_1206.pcap" "/home/njust/数据集/数据集调研/pcap/synthetic_attack/dataset/anonymized/full_anonymized/Sunday_2021-05-02_1206_adjusted.pcap"
```
# htop查看每个核心占用，一个100%，其它接近0
接收包数比发送多一些，说明没有堵塞，且速度达到1000Mbps，具体如下
```
Actual: 3446459 packets (1528766999 bytes) sent in 12.90 seconds
Rated: 118490699.0 Bps, 947.92 Mbps, 267125.94 pps
Statistics for network device: enp7s0
        Successful packets:        3446459
        Failed packets:            0
        Truncated packets:         0
        Retried packets (ENOBUFS): 0
        Retried packets (EAGAIN):  0

./example-app 
包个数：3450246
```

===
This folder contains the source code and a CMake file of a simple application that uses PcapPlusPlus.

The code is based on the "Hello World" application in PcapPlusPlus Tutorials (https://pcapplusplus.github.io/docs/tutorials/intro#writing-a-simple-app-including-a-makefile).

In order to build the application please use the following parameters in CMake command:

 - `-DPcapPlusPlus_ROOT=<PACKAGE_DIR>` - where `PACKAGE_DIR` is PcapPlusPlus package path
 - `-DPCAP_ROOT=<WinPcap_OR_Npcap_DIR>` - ONLY REQUIRED ON WINDOWS, `WinPcap_OR_Npcap_DIR` is WinPcap/Npcap SDK path
 - `-DPacket_ROOT=<WinPcap_OR_Npcap_DIR>` - ONLY REQUIRED ON WINDOWS, `WinPcap_OR_Npcap_DIR` is WinPcap/Npcap SDK path
# error: ‘icmphdr’ is not a member of ‘pcpp’; did you mean ‘iphdr’?:忘记包含头文件了
#include <IcmpLayer.h>
# error:tcp_attribute(&parsedPacket); ‘parsedPacket’ declared as reference but not initialized:实例语法错了
tcp_attribute TcpAttr(&parsedPacket);

