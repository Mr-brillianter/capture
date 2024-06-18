// TODO：移除不用的头文件 2.输出增加IP和端口
#pragma once

#include <vector>
#include <unordered_map>
#include <functional>
#include <sstream>
#include "TcpLayer.h"
#include <UdpLayer.h>
#include <IcmpLayer.h>
#include "IPv4Layer.h"
#include "PayloadLayer.h"
#include "PacketUtils.h"
#include "SystemUtils.h"
#include <ctime>
#include <fstream>
#include <curl/curl.h>
#include <nlohmann/json.hpp>

#include "es.h"

enum ProtocolTrans
{
    tcp,
    udp,
    icmp
};

// ipv4基类，一般不直接调用
class ipv4_attribute
{
private:
    uint32_t hash_val;   // 五元组计算的流ID
    int packet_len;  // 包长度
    timespec timestamp; // 时间戳
    std::string src_ip; // 源ip
    std::string dst_ip; // 目的ip
    
    // ipv4 属性
    uint8_t ttl;// 生存时间
    uint8_t tos;// 服务类型
    uint16_t id;// 标识
    uint16_t offset;// 偏移
    uint8_t protocol_ip; //ip包类型
public:
    uint16_t src_port;      // 源端口,icmp没有
    uint16_t dst_port;      // 目的端口,icmp没有
    ProtocolTrans protocol; // 传输层协议类型
    uint16_t len_load;      // 负载长度

    
    ipv4_attribute(pcpp::Packet *packet);// 构造函数
    ~ipv4_attribute(){};// 析构函数

    nlohmann::json j;//属性json
    virtual void attr2json()
    { // 转到json

        j["hash_val"] = hash_val;
        j["src_ip"] = src_ip;
        j["dst_ip"] = dst_ip;
        j["src_port"] = src_port;
        j["dst_port"] = dst_port;
        j["protocol"] = protocol;
        j["packet_len"] = packet_len;
        j["tv_nsec"] = timestamp.tv_nsec;
        j["tv_sec"] = timestamp.tv_sec;
        j["len_load"] = len_load;

        j["ip"]["ttl"]=ttl;
        j["ip"]["tos"]=tos;
        j["ip"]["id"]=id;
        j["ip"]["offset"]=offset;
        j["ip"]["protocol_ip"]=protocol_ip;
    };
    void json2db()
    { // 送到数据库
        std::string json_data = j.dump();
        std::string esResponse = uploadJsonToElasticsearch("http://localhost:9200/example_analyzer/_doc", json_data);
        std::cout << "Elasticsearch 响应: " << esResponse << std::endl;
    };
};

// 构造函数
ipv4_attribute::ipv4_attribute(pcpp::Packet *packet)
{
    // 根据一个包的五元组，计算流ID
    hash_val = pcpp::hash5Tuple(packet);
    // 获取包长度
    packet_len = packet->getRawPacket()->getRawDataLen();
    // 获取时间戳
    timestamp = packet->getRawPacket()->getPacketTimeStamp();
    // 获取包的五元组，存起来便于检索
    src_ip = packet->getLayerOfType<pcpp::IPv4Layer>()->getSrcIPAddress().toString();
    dst_ip = packet->getLayerOfType<pcpp::IPv4Layer>()->getDstIPAddress().toString();
}

// 构造一个tcp包属性类
class tcp_attribute : public ipv4_attribute
{
private:
    uint16_t flag;
    // flag_fin,flag_syn,flag_rst,flag_psh,flag_ack,flag_urg,flag_ece,flag_cwr;
    uint32_t sequence_num;
    uint32_t ack_num;
    uint16_t window_size;
public:
    // 构造函数
    tcp_attribute(pcpp::Packet *packet) : ipv4_attribute(packet)
    {
        protocol = tcp;
        pcpp::TcpLayer *tcpLayer = packet->getLayerOfType<pcpp::TcpLayer>();
        pcpp::tcphdr *tcpHeader = tcpLayer->getTcpHeader();
        src_port = packet->getLayerOfType<pcpp::TcpLayer>()->getSrcPort();
        dst_port = packet->getLayerOfType<pcpp::TcpLayer>()->getDstPort();
        flag = 0x00;
        flag = (tcpHeader->finFlag << 7)
            | (tcpHeader->synFlag << 6)
            | (tcpHeader->rstFlag << 5)
            | (tcpHeader->pshFlag << 4)
            | (tcpHeader->ackFlag << 3)
            | (tcpHeader->urgFlag << 2)
            | (tcpHeader->eceFlag << 1)
            | (tcpHeader->cwrFlag << 0);
        sequence_num = tcpHeader->sequenceNumber;
        ack_num = tcpHeader->ackNumber;
        len_load = tcpLayer->getLayerPayloadSize();
        window_size = tcpHeader->windowSize;
    }
    void attr2json() override
    { // 重载虚函数，实现额外字段转json
        ipv4_attribute::attr2json();
        j["tcp"]["flag"] = flag;
        j["tcp"]["sequence_num"] = sequence_num;
        j["tcp"]["ack_num"] = ack_num;
        j["tcp"]["window_size"] = window_size;
    }
};

// 构造一个udp包属性类
class udp_attribute : public ipv4_attribute
{
private:
    uint16_t len_udp;
public:
    // 构造函数
    udp_attribute(pcpp::Packet *packet) : ipv4_attribute(packet)
    {
        // assert(packet->isPacketOfType(pcpp::UDP)); //DEBUG,RELEASE REMOVE!
        src_port = packet->getLayerOfType<pcpp::UdpLayer>()->getSrcPort();
        dst_port = packet->getLayerOfType<pcpp::UdpLayer>()->getDstPort();
        protocol = udp;

        pcpp::UdpLayer *udpLayer = packet->getLayerOfType<pcpp::UdpLayer>();
        pcpp::udphdr *udpHeader = udpLayer->getUdpHeader();
        len_udp = udpHeader->length;
        len_load = udpLayer->getLayerPayloadSize(); // 放入负载长度
    }
    void attr2json() override
    { // 重载虚函数，实现额外字段转json
        ipv4_attribute::attr2json();
        j["udp"]["len_udp"] = len_udp;
    }
};

// 构造一个icmp包属性类
class icmp_attribute : public ipv4_attribute
{
private:
    uint8_t icmp_code;
    uint8_t icmp_type;
public:
    // 构造函数
    icmp_attribute(pcpp::Packet *packet) : ipv4_attribute(packet)
    {
        // assert(packet->isPacketOfType(pcpp::ICMP)); //DEBUG,RELEASE REMOVE!
        src_port = 0; // no use
        dst_port = 0;
        protocol = icmp;

        pcpp::IcmpLayer *icmpLayer = packet->getLayerOfType<pcpp::IcmpLayer>();
        pcpp::icmphdr *icmpHeader = icmpLayer->getIcmpHeader();

        icmp_code = icmpHeader->code;
        icmp_type = icmpHeader->type;
    }
    void attr2json() override
    { // 重载虚函数，实现额外字段转json
        ipv4_attribute::attr2json();
        j["icmp"]["code"] = icmp_code;
        j["icmp"]["type"] = icmp_type;
    }
};

// http\dns\ssl
