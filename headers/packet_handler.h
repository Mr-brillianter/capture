#pragma once

#include <vector>
#include <queue>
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

// 最大队列长度（调整以获得最佳速度）
#define MAX_QUEUE_LENGTH 20000
// 包统一属性的长度，用于预分配模板字符串长度
#define PAC_UNI_ATTR_LEN 44
// 传输协议枚举
enum ProtocolTrans
{
    tcp,
    udp,
    icmp
};

// 包统一属性基类,表征了ipv4的IP到传输层大多好用的属性
class unifiedPacketAttr
{
private:
    uint32_t hash_val;  // 五元组计算的流ID
    int packet_len;     // 包长度
    timespec timestamp; // 时间戳
    std::string src_ip; // 源ip
    std::string dst_ip; // 目的ip

    // ipv4 属性
    uint8_t ttl;         // 生存时间
    uint8_t tos;         // 服务类型
    uint16_t id;         // 标识
    uint16_t offset;     // 偏移
    uint8_t protocol_ip; // ip包类型

    // 传输层通用属性
    ProtocolTrans protocol; // 传输层协议类型
    uint16_t len_load;      // 负载长度
    uint16_t src_port;      // 源端口,icmp没有
    uint16_t dst_port;      // 目的端口,icmp没有
    uint32_t ack_num;       // 确认号，udp没有
    uint32_t sequence_num;  // 序列号，udp没有

    // tcp属性
    uint16_t flag;        // 标志位
    uint16_t window_size; // 窗口大小

    // udp属性
    uint16_t len_udp;
    ; // udp长度

    // icmp属性
    uint8_t icmp_type; // icmp类型
    uint8_t icmp_code; // icmp代码
public:
    unifiedPacketAttr(pcpp::Packet *packet); // 构造函数
    ~unifiedPacketAttr(){};                  // 析构函数

    nlohmann::json j; // 属性json
    void attr2json()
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

        j["ip"]["ttl"] = ttl;
        j["ip"]["tos"] = tos;
        j["ip"]["id"] = id;
        j["ip"]["offset"] = offset;
        j["ip"]["protocol_ip"] = protocol_ip;

        if (protocol == tcp)
        {
            j["tcp"]["flag"] = flag;
            j["tcp"]["sequence_num"] = sequence_num;
            j["tcp"]["ack_num"] = ack_num;
            j["tcp"]["window_size"] = window_size;
        }
        else if (protocol == udp)
        {
            j["udp"]["len_udp"] = len_udp;
        }
        else if (protocol == icmp)
        {
            j["icmp"]["code"] = icmp_code;
            j["icmp"]["type"] = icmp_type;
        }
    };
    std::string getjson()
    { // 获取json
        attr2json();
        return j.dump();
    };
};

// 构造函数
unifiedPacketAttr::unifiedPacketAttr(pcpp::Packet *packet)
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

    if (packet->isPacketOfType(pcpp::TCP))
    {
        protocol = tcp;
        pcpp::TcpLayer *tcpLayer = packet->getLayerOfType<pcpp::TcpLayer>();
        pcpp::tcphdr *tcpHeader = tcpLayer->getTcpHeader();
        src_port = packet->getLayerOfType<pcpp::TcpLayer>()->getSrcPort();
        dst_port = packet->getLayerOfType<pcpp::TcpLayer>()->getDstPort();
        flag = 0x00;
        flag = (tcpHeader->finFlag << 7) | (tcpHeader->synFlag << 6) | (tcpHeader->rstFlag << 5) | (tcpHeader->pshFlag << 4) | (tcpHeader->ackFlag << 3) | (tcpHeader->urgFlag << 2) | (tcpHeader->eceFlag << 1) | (tcpHeader->cwrFlag << 0);
        sequence_num = tcpHeader->sequenceNumber;
        ack_num = tcpHeader->ackNumber;
        len_load = tcpLayer->getLayerPayloadSize();
        window_size = tcpHeader->windowSize;
    }
    else if (packet->isPacketOfType(pcpp::UDP))
    {
        src_port = packet->getLayerOfType<pcpp::UdpLayer>()->getSrcPort();
        dst_port = packet->getLayerOfType<pcpp::UdpLayer>()->getDstPort();
        protocol = udp;

        pcpp::UdpLayer *udpLayer = packet->getLayerOfType<pcpp::UdpLayer>();
        pcpp::udphdr *udpHeader = udpLayer->getUdpHeader();
        len_udp = udpHeader->length;
        len_load = udpLayer->getLayerPayloadSize(); // 放入负载长度
    }
    else if (packet->isPacketOfType(pcpp::ICMP))
    {
        src_port = 0; // no use
        dst_port = 0;
        protocol = icmp;

        pcpp::IcmpLayer *icmpLayer = packet->getLayerOfType<pcpp::IcmpLayer>();
        pcpp::icmphdr *icmpHeader = icmpLayer->getIcmpHeader();

        icmp_code = icmpHeader->code;
        icmp_type = icmpHeader->type;
    }
}
// http\dns\ssl

// 包处理类回调：统计、批量存入ES
class packet_handler
{
private:
    // 包的json队列
    std::queue<std::string> strings;
    int queue_len; // 当前包队列长度
    std::string template_str;
    bool is_first;
    bool is_second;


public:
    long long packet_count; // 已处理的包个数
    packet_handler()
    {
        template_str = "";
        is_first = true;
        is_second = true;
    };
    ~packet_handler(){};
    // 处理函数
    void haddle_packet(pcpp::Packet *packet)
    {
        unifiedPacketAttr packet_attr(packet);
        packet_count++;
        queue_len++;
        strings.push(packet_attr.getjson());
        //std::cout << "queue_len: " << queue_len << std::endl;
        if (queue_len >= MAX_QUEUE_LENGTH) // 如果达到一定数量，就批量存入ES
        {
            std::cout<<"fffff.."<<std::endl;
            send2db();
        }
    };
    void send2db()
    { // 送到数据库
        std::cout<<"dd.."<<std::endl;
            for (size_t i = 0; i < strings.size(); ++i)
        {
            std::cout<<"ee.."<<std::endl;
            template_str += "{\"index\":{\"_index\":\"live\"}}\n" + strings.front() + '\n';
            strings.pop();
        }
        // if (is_first)
        // {

        //     // is_first=false;
        // }
        // else
        // {
        //     // if (is_second)
        //     // {
        //     //     for (size_t i = 0; i < strings.size(); ++i)
        //     //     {
        //     //         // 使用strings[i]替换当前位置的"%s"
        //     //         template_str.replace((29+PAC_UNI_ATTR_LEN+1)*i+14, 2, strings.front());
        //     //         strings.pop();
        //     //     }
        //     //     is_second = false;
        //     // }
        //     // else{
        //     //     for (size_t i = 0; i < strings.size(); ++i)
        //     //     {
        //     //         // 使用strings[i]替换当前位置的"%s"
        //     //         template_str.replace((29+PAC_UNI_ATTR_LEN+1)*i+14, 44, strings.front());
        //     //         strings.pop();
        //     //     }  
        //     // }
        // }
        #ifdef DEBUG
        std::cout<<template_str<<std::endl;
        #endif
        // 发送构建好的字符串
        //uploadJsonToElasticsearch("http://localhost:9200/unifiedPacketAttr/_bulk", template_str);
        template_str="";
        if (packet_count%20000==0)
        {
            get_packet_num();
            // std::cout<<template_str.length()<<std::endl;
        }
        queue_len = 0;
    };
    // 获取包个数
    long long get_packet_num()
    {
        // std::cout << "\r存放包数： " << packet_count;
        std::cout << "存放包数： " << packet_count<<std::endl;
        std::cout.flush(); 
    };
};