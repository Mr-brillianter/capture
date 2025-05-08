# 高性能网络流量分析系统

## 系统概述
这是一个基于 PcapPlusPlus、PF_RING 和 ClickHouse 构建的高性能网络流量分析系统，专注于实时流量捕获、解析与存储。

## 核心特性
### 数据捕获能力
- ✨ 实时在线流量捕获和解析
- 📦 离线数据包文件解析支持
- 🚀 处理性能超过 2Gbps

### 流量分析引擎
- 🔄 维护动态流表（LUT）结构
- 🌐 支持网络层和传输层的统一流级表征
- 📊 提供基础流量统计分析功能

### 系统架构
- 💾 采用 ClickHouse 作为高性能数据仓库
- 🔌 集成 Python Socket 通信接口（端口 8888）
- 🛠️ 基于 PcapPlusPlus 和 PF_RING 的高效数据包处理

### 技术优势
- 高性能：突破 2Gbps 处理速率
- 灵活性：支持在线/离线双模式解析
- 可扩展：完整的数据存储与分析管道

这个系统完美结合了高性能网络数据捕获和现代数据仓库技术，为网络流量分析提供了一个强大而完整的解决方案。

```
chmod 777 ./autorun.sh
./autorun.sh

sudo cmake --build build/
sudo ./bin/live_uni_pac_attr


sudo insmod /home/njust/program/PF_RING/kernel/pf_ring.ko
```
# 流量重放
```
apt install tcpreplay

sudo tcpreplay --topspeed -i enp7s0 "/home/njust/数据集/数据集调研/pcap/synthetic_attack/dataset/anonymized/full_anonymized/Sunday_2021-05-02_1206_adjusted.pcap"

```
# 列出pfring网卡
```sh
/home/njust/program/pfringPcapPlusPlus/PcapPlusPlus/build/examples_bin# ./PfRingTrafficFilter --list
    -> Name: enp7s0   Index: 3     MAC address: 14:d8:64:92:f0:cb   Available RX channels: 8   MTU: 1518
    -> Name: any      Index: N/A   MAC address: N/A                 Available RX channels: 0   MTU: 18
    -> Name: lo       Index: 1     MAC address: N/A                 Available RX channels: 1   MTU: 65554
    -> Name: eno1     Index: 2     MAC address: e8:9c:25:98:aa:2a   Available RX channels: 1   MTU: 1518
    -> Name: docker0  Index: 4     MAC address: 02:42:3a:d5:a3:68   Available RX channels: 1   MTU: 1518
    -> Name: br-e5358eb32785 Index: 5     MAC address: 02:42:a1:26:60:29   Available RX channels: 1   MTU: 1518
```


# 测试pfring
```sh
./PfRingTrafficFilter -n enp7s0
```

# clickhouse
```sh
clickhouse-server
```
# clickhouse的cpp通信库安装
```sh
git clone https://github.com/ClickHouse/clickhouse-cpp.git
cd clickhouse-cpp
git submodule update --init --recursive
cmake . -B build -DCMAKE_BUILD_TYPE=Debug
cmake --build build
cd build 
make install
```
# 错误处理
## tcpreplay时的错误：Unable to send packet: Error with PF_PACKET send() [42]: Message too long (errno = 90)
原因MTU过小，pcap中包长过大，ip link show dev enp7s0查看网卡mtu：1500，使用editcap分包软件分pcap，用-s使得包长不超过1472
```bash
editcap -s 1472 "/home/njust/数据集/数据集调研/pcap/synthetic_attack/dataset/anonymized/full_anonymized/Sunday_2021-05-02_1206.pcap" "/home/njust/数据集/数据集调研/pcap/synthetic_attack/dataset/anonymized/full_anonymized/Sunday_2021-05-02_1206_adjusted.pcap"
```

## error: ‘icmphdr’ is not a member of ‘pcpp’; did you mean ‘iphdr’?:
忘记包含头文件
#include <IcmpLayer.h>
## error:tcp_attribute(&parsedPacket); ‘parsedPacket’ declared as reference but not initialized:实例语法错了
tcp_attribute TcpAttr(&parsedPacket);

# 参考：
[PcapPlusPlus Doc](https://pcapplusplus.github.io/api-docs/v23.09/)
[CLickhouse Doc](https://clickhouse.com/docs)