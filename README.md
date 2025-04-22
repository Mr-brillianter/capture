chmod 777 ./autorun.sh
./autorun.sh

sudo cmake --build build/
sudo ./bin/live_uni_pac_attr


sudo insmod /home/njust/program/PF_RING/kernel/pf_ring.ko

PcapPlusPlus Example Application
================================
https://pcapplusplus.github.io/api-docs/v23.09/

=================================

```
apt install tcpreplay

sudo tcpreplay --topspeed -i enp7s0 "/home/njust/数据集/数据集调研/pcap/synthetic_attack/dataset/anonymized/full_anonymized/Sunday_2021-05-02_1206_adjusted.pcap"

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
# 头文件说明：封装了几种可能的实现
        headers/
        ├── es.h ES数据库存放json
        ├── LinkedQueueFlow.h 未使用
        ├── operator_pacLenSeq.h 只存流长度序列
        ├── operator_UniAttr.h   只存流统一表征
        ├── packet_attribute.h   存包的统一表征，但是三种传输层使用三个类
        └── uniReprPacket.h       存包的统一表征，使用一个类
        src/
        ├── pcap_process.cpp 类似live_process.cpp，输入pcap文件，输出流属性csv
        ├── live_process.cpp 从在线捕获到流属性放入csv（被注释）或ES数据库
        ├── live_process_pac.cpp 包级别进行处理，与packet_attribute.h中的抽象配合
        ├── live_uni_pac_attr.cpp 包级别进行处理，从在线抓包到包的统一属性放入ES
# ES：
在 Elasticsearch 的 _bulk API 中，update 操作可以与 doc 和 script 参数一起使用，但它们并不是一一对应的。

update 操作用于更新现有文档。你可以使用 doc 参数指定要更新的字段及其新值，也可以使用 script 参数指定一个更新脚本。
https://www.elastic.co/guide/en/elasticsearch/reference/7.10/docs-bulk.html#bulk-api-request-body

index和create操作很像，create在索引中创建一个新文档，如果文档已经存在，则抛出异常。index在索引中创建一个新文档，如果文档已经存在，则替换现有文档。
```
POST _bulk
{ "index" : { "_index" : "test", "_id" : "1" } }
{ "field1" : "value1" }

{ "delete" : { "_index" : "test", "_id" : "2" } }

{ "create" : { "_index" : "test", "_id" : "3" } }
{ "field1" : "value3" }

{ "update" : {"_id" : "1", "_index" : "test"} }
{ "doc" : {"field2" : "value2"} }
```
在 Elasticsearch 的 _bulk API 中，每个操作之间需要使用新行（\n）分隔。这是 _bulk API 的一个要求，用于确保请求易于阅读和解析。
```
curl -X POST "localhost:9200/test/_bulk?pretty" -H 'Content-Type: application/json' -d'{ "index" : {} }
{ "field1" : "value1" }
'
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


# 列出pfring网卡
/home/njust/program/pfringPcapPlusPlus/PcapPlusPlus/build/examples_bin# ./PfRingTrafficFilter --list
    -> Name: enp7s0   Index: 3     MAC address: 14:d8:64:92:f0:cb   Available RX channels: 8   MTU: 1518
    -> Name: any      Index: N/A   MAC address: N/A                 Available RX channels: 0   MTU: 18
    -> Name: lo       Index: 1     MAC address: N/A                 Available RX channels: 1   MTU: 65554
    -> Name: eno1     Index: 2     MAC address: e8:9c:25:98:aa:2a   Available RX channels: 1   MTU: 1518
    -> Name: docker0  Index: 4     MAC address: 02:42:3a:d5:a3:68   Available RX channels: 1   MTU: 1518
    -> Name: br-e5358eb32785 Index: 5     MAC address: 02:42:a1:26:60:29   Available RX channels: 1   MTU: 1518


# test pfring
./PfRingTrafficFilter -n enp7s0

# clickhouse
```
clickhouse-server
```

```
git clone https://github.com/ClickHouse/clickhouse-cpp.git
cd clickhouse-cpp
git submodule update --init --recursive
cmake . -B build -DCMAKE_BUILD_TYPE=Debug
cmake --build build
cd build 
make install
```
<!-- sudo apt install  liblz4-dev -->
