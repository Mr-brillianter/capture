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

// 数据包基类，一般不直接调用
class packet_attribute
{
private:
    uint32_t hashVal;   // 五元组计算的流ID
    int packet_length;  // 包长度
    timespec timestamp; // 时间戳
    std::string src_ip; // 源ip
    std::string dst_ip; // 目的ip
public:
    uint16_t src_port;      // 源端口,icmp没有
    uint16_t dst_port;      // 目的端口,icmp没有
    ProtocolTrans protocol; // 传输层协议类型
    packet_attribute(pcpp::Packet *packet);
    ~packet_attribute(){};

    nlohmann::json j;
    virtual void attr2json()
    { // 转到json
        j["name"] = "example";
        j["hashVal"] = hashVal;
        j["SrcIP"] = src_ip;
        j["DstIP"] = dst_ip;
        j["SrcPort"] = src_port;
        j["DstPort"] = dst_port;
        j["Protocol"] = protocol;
        j["packet_length"] = packet_length;
        j["tv_nsec"] = timestamp.tv_nsec;
        j["tv_sec"] = timestamp.tv_sec;
    };
    void json2db()
    { // 送到数据库
        std::string json_data = j.dump();
        std::string esResponse = uploadJsonToElasticsearch("http://localhost:9200/example_analyzer/_doc", json_data);
        std::cout << "Elasticsearch 响应: " << esResponse << std::endl;
    };
};

// 构造函数
packet_attribute::packet_attribute(pcpp::Packet *packet)
{
    // 根据一个包的五元组，计算流ID
    hashVal = pcpp::hash5Tuple(packet);
    // 获取包长度
    packet_length = packet->getRawPacket()->getRawDataLen();
    // 获取时间戳
    timestamp = packet->getRawPacket()->getPacketTimeStamp();
    // 获取包的五元组，存起来便于检索
    src_ip = packet->getLayerOfType<pcpp::IPv4Layer>()->getSrcIPAddress().toString();
    dst_ip = packet->getLayerOfType<pcpp::IPv4Layer>()->getDstIPAddress().toString();
}

// 构造一个tcp包属性类
class tcp_attribute : public packet_attribute
{
private:
    uint16_t flag_fin;
    uint16_t flag_syn;
    uint16_t flag_rst;
    uint16_t flag_psh;
    uint16_t flag_ack;
    uint16_t flag_urg;
    uint16_t flag_ece;
    uint16_t flag_cwr;
    uint16_t len_load;

public:
    // 构造函数
    tcp_attribute(pcpp::Packet *packet) : packet_attribute(packet)
    {
        protocol = tcp;
        pcpp::TcpLayer *tcpLayer = packet->getLayerOfType<pcpp::TcpLayer>();
        pcpp::tcphdr *tcpHeader = tcpLayer->getTcpHeader();
        src_port = packet->getLayerOfType<pcpp::TcpLayer>()->getSrcPort();
        dst_port = packet->getLayerOfType<pcpp::TcpLayer>()->getDstPort();
        flag_fin = tcpHeader->finFlag;
        flag_syn = tcpHeader->synFlag;
        flag_rst = tcpHeader->rstFlag;
        flag_psh = tcpHeader->pshFlag;
        flag_ack = tcpHeader->ackFlag;
        flag_urg = tcpHeader->urgFlag;
        flag_ece = tcpHeader->eceFlag;
        flag_cwr = tcpHeader->cwrFlag;
        len_load = tcpLayer->getLayerPayloadSize();
    }
    void attr2json() override
    { // 重载虚函数，实现额外字段转json
        packet_attribute::attr2json();
        j["fin"] = flag_fin;
        j["syn"] = flag_syn;
        j["rst"] = flag_rst;
        j["psh"] = flag_psh;
        j["ack"] = flag_ack;
        j["urg"] = flag_urg;
        j["ece"] = flag_ece;
        j["cwr"] = flag_cwr;
        j["len_load"] = len_load;
        json2db();
    }
};

// 构造一个udp包属性类
class udp_attribute : public packet_attribute
{
private:
    uint16_t len_udp;
    uint16_t len_load;

public:
    // 构造函数
    udp_attribute(pcpp::Packet *packet) : packet_attribute(packet)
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
        packet_attribute::attr2json();
        j["len_udp"] = len_udp;
        j["len_load"] = len_load;
        json2db();
    }
};

// 构造一个icmp包属性类
class icmp_attribute : public packet_attribute
{
private:
    uint8_t icmp_code;
    uint8_t icmp_type;

public:
    // 构造函数
    icmp_attribute(pcpp::Packet *packet) : packet_attribute(packet)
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
        packet_attribute::attr2json();
        j["icmp_code"] = icmp_code;
        j["icmp_type"] = icmp_type;
        json2db();
    }
};

// http\dns\ssl
