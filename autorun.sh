# 本文件包含了常用命令 

# root权限打开VScode
sudo code . --no-sandbox --user-data-dir='./usr-data/'
# 修改归属避免提交commit、修改和打开vscode问题
sudo chown njust:njust .

# 使用libpcap-PcapPlusPlus
cmake -S . -B build -DPcapPlusPlus_ROOT=/home/njust/program/pcapplusplus-23.09-ubuntu-20.04-gcc-9.4.0-x86_64
# 使用PFRing-PcapPlusPlus
cmake -S . -B build -DPcapPlusPlus_ROOT=/home/njust/program/pfringPcapPlusPlus/LibPcapPlusPlus

# # 计时
# /usr/bin/time -v ./example-app "$1"
time ./bin/pcap2csv /home/njust/program/pcapplusplus-23.09-ubuntu-20.04-gcc-9.4.0-x86_64/backend-demo/data/traffic/数据集1/TrafficSets.txt /home/njust/program/pcapplusplus-23.09-ubuntu-20.04-gcc-9.4.0-x86_64/backend-demo/data/traffic/数据集1/FlowAttr.csv
# tcpreplay --topspeed -i enp7s0 "/home/njust/数据集/数据集调研/pcap/synthetic_attack/dataset/anonymized/full_anonymized/Sunday_2021-05-02_1206_adjusted.pcap"

# create tables
CREATE TABLE IF NOT EXISTS default.packets (insertTime DateTime DEFAULT now(),hashVal UInt32,packetLen Int32,tvSec UInt32,tvNsec UInt32,srcIp String,
dstIp String,ttl UInt8,tos UInt8,id UInt16,offset UInt16,protocolIP  UInt8,protocol UInt8,lenLoad UInt16,srcPort UInt16,
dstPort UInt16,ackNum UInt32,seqNum UInt32,flag UInt16,window UInt16,lenUdp UInt16,icmpType UInt8,icmpCode UInt8,) 
ENGINE = MergeTree()
ORDER BY (insertTime,hashVal)

# # 查看一个表有多少行
SELECT count() FROM default.packets

# # 删除表
DROP TABLE default.packets
DROP TABLE default.hashVal_summary
DROP TABLE default.protocol_hash_table
DROP TABLE default.src_ip_hash_table
# 查看表大小:
# SELECT formatReadableSize(sum(data_compressed_bytes)) AS table_size
FROM system.parts
WHERE active AND database = 'default' AND table = 'numbers'

# tvSec列的统计
SELECT count(tvSec), min(tvSec), max(tvSec),
       avg(tvSec), stddevSamp(tvSec)
FROM default.packets;

# 中位数
SELECT quantile(0.5)(tvSec) as median
FROM default.packets;

# # 查看列的概要统计（如果启用了 MergeTree 表引擎的总结计数器） FAILED
# SELECT * FROM system.parts WHERE table = 'default';
# # 直方图函数 FAILED
# SELECT histogram(tvSec, 10) AS histogram_data
# FROM default.packets;

# SELECT hashVal FROM default.src_ip_hash_table WHERE srcIp = '8.8.4.4';


# 列出所有的表和数据库
# SHOW DATABASES;
# SHOW TABLES;

# query clickhouse version
# SELECT version();


WITH filtered_hashVals AS (
    SELECT hashVal 
    FROM hashVal_summary 
    WHERE packet_count > 50 
          AND latest_insertTime < now() - INTERVAL 5 SECOND 
          AND packet_count - calculated_packet_count > 50
)
SELECT 
    hashVal,
    groupArray(ttl),
    groupArray(tos),
    groupArray(id),
    groupArray(offset),
    groupArray(packetLen),
    groupArray(tvNsec),
    groupArray(lenLoad),
    groupArray(ackNum),
    groupArray(seqNum),
    groupArray(flag),
    groupArray(window),
    groupArray(lenUdp),
    groupArray(icmpType),
    groupArray(icmpCode)
FROM packets
WHERE hashVal IN filtered_hashVals
GROUP BY hashVal;

# ./bin/pcap_uni_pac_attr "/home/njust/数据集/数据集调研/pcap/synthetic_attack/dataset/anonymized/full_anonymized/Monday_2021-03-29.anonymized.pcap" "pcap_demo"