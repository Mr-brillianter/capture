/**
 * @file unifiedPacketAttr.h
 * @brief 统一包属性类
 * @details 此文件定义了统一包属性类，用于从网络包中提取和存储各层协议的属性信息。
 *          包括IPv4层、传输层（TCP/UDP/ICMP）的各种字段信息。
 * @author 网络流量分析团队
 * @date 2024
 * @version 1.0
 */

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
#include <clickhouse/client.h>

/**
 * @def MAX_QUEUE_LENGTH
 * @brief 最大队列长度（调整以获得最佳速度）
 * @details 定义处理队列的最大长度，用于优化处理性能
 */
#define MAX_QUEUE_LENGTH 20000

using namespace clickhouse;

/**
 * @class unifiedPacketAttr
 * @brief 包统一属性基类，表征了IPv4的IP到传输层大多数有用的属性
 * @details 从网络包中提取各层协议的关键属性，包括五元组信息、时间戳、
 *          IPv4层属性、传输层属性等，为后续分析提供统一的数据结构。
 */
class unifiedPacketAttr
{
public:
    // 流标识和基本信息
    uint32_t hash_val;          /**< @brief 五元组计算的流ID */
    uint32_t packet_len;        /**< @brief 包长度 */
    uint32_t tv_sec;            /**< @brief 时间戳（秒） */
    uint32_t tv_nsec;           /**< @brief 时间戳（纳秒） */
    std::string src_ip;         /**< @brief 源IP地址 */
    std::string dst_ip;         /**< @brief 目的IP地址 */

    // IPv4层属性
    uint8_t ttl;                /**< @brief 生存时间（Time To Live） */
    uint8_t tos;                /**< @brief 服务类型（Type of Service） */
    uint16_t id;                /**< @brief IP标识字段 */
    uint16_t offset;            /**< @brief 片偏移字段 */
    uint16_t len_ip;            /**< @brief IP段总长度 */
    bool ip_version;            /**< @brief IP版本号，0:IPv4, 1:IPv6 */
    uint8_t protocol_ip;        /**< @brief IP协议类型字段 */

    // 传输层通用属性
    uint8_t protocol;           /**< @brief 传输层协议类型：TCP=0, UDP=1, ICMP=2 */
    uint16_t len_load;          /**< @brief 负载长度 */
    uint16_t src_port;          /**< @brief 源端口（ICMP无此字段） */
    uint16_t dst_port;          /**< @brief 目的端口（ICMP无此字段） */
    uint32_t ack_num;           /**< @brief 确认号（UDP无此字段） */
    uint32_t seq_num;           /**< @brief 序列号（UDP无此字段） */

    // TCP专用属性
    uint16_t flag;              /**< @brief TCP标志位 */
    uint16_t window;            /**< @brief TCP窗口大小 */

    // UDP专用属性
    uint16_t len_udp;           /**< @brief UDP长度字段 */

    // ICMP专用属性
    uint8_t icmp_type;          /**< @brief ICMP类型 */
    uint8_t icmp_code;          /**< @brief ICMP代码 */

    /**
     * @brief 构造函数
     * @param packet 要解析的网络包指针
     * @details 从给定的网络包中提取各层协议的属性信息
     */
    unifiedPacketAttr(pcpp::Packet *packet);

    /**
     * @brief 析构函数
     * @details 清理资源
     */
    ~unifiedPacketAttr(){};
};

/**
 * @brief 构造函数实现
 * @details 解析网络包的各层协议信息：
 *          1. 计算五元组哈希值作为流ID
 *          2. 提取包长度和时间戳
 *          3. 解析IPv4层属性
 *          4. 根据协议类型解析传输层属性（TCP/UDP/ICMP）
 */
unifiedPacketAttr::unifiedPacketAttr(pcpp::Packet *packet)
{
    // 根据一个包的五元组，计算流ID
    hash_val = pcpp::hash5Tuple(packet);
    
    // 获取包长度 int->uint32_t
    packet_len = static_cast<uint32_t>(packet->getRawPacket()->getRawDataLen());
    
    // 获取时间戳
    timespec timestamp = packet->getRawPacket()->getPacketTimeStamp();
    tv_sec = timestamp.tv_sec;
    tv_nsec = timestamp.tv_nsec;

    pcpp::IPv4Layer* ipv4layer = packet->getLayerOfType<pcpp::IPv4Layer>();
    
    // 获取包的五元组，存起来便于检索
    src_ip = ipv4layer->getSrcIPAddress().toString();
    dst_ip = ipv4layer->getDstIPAddress().toString();
    
    // 获取IPv4层属性
    pcpp::iphdr* ipv4hdr = ipv4layer->getIPv4Header();
    tos    = ipv4hdr->typeOfService;
    id     = ipv4hdr->ipId;
    offset = ipv4hdr->fragmentOffset;
    len_ip = ipv4hdr->totalLength;
    ttl    = ipv4hdr->timeToLive;
    protocol_ip = ipv4hdr->protocol;

    // 判断IP版本
    if(ipv4hdr->ipVersion==4)
    {
        ip_version = 0;
    }
    else if(ipv4hdr->ipVersion==6)
    {
        ip_version = 1; // 其实传入已经判断过了
    }

    // 根据传输层协议类型解析相应属性
    if (packet->isPacketOfType(pcpp::TCP))
    {
        protocol = 0; // TCP协议
        pcpp::TcpLayer *tcpLayer = packet->getLayerOfType<pcpp::TcpLayer>();
        pcpp::tcphdr *tcpHeader = tcpLayer->getTcpHeader();
        
        // 获取端口信息
        src_port = packet->getLayerOfType<pcpp::TcpLayer>()->getSrcPort();
        dst_port = packet->getLayerOfType<pcpp::TcpLayer>()->getDstPort();
        
        // 组装TCP标志位
        flag = 0x00;
        flag = (tcpHeader->finFlag << 7) | (tcpHeader->synFlag << 6) | (tcpHeader->rstFlag << 5) | 
               (tcpHeader->pshFlag << 4) | (tcpHeader->ackFlag << 3) | (tcpHeader->urgFlag << 2) | 
               (tcpHeader->eceFlag << 1) | (tcpHeader->cwrFlag << 0);
        
        // 获取TCP序列号和确认号
        seq_num = tcpHeader->sequenceNumber;
        ack_num = tcpHeader->ackNumber;
        
        // 获取负载长度和窗口大小
        len_load = tcpLayer->getLayerPayloadSize();
        window = tcpHeader->windowSize;
    }
    else if (packet->isPacketOfType(pcpp::UDP))
    {
        protocol = 1; // UDP协议
        
        // 获取端口信息
        src_port = packet->getLayerOfType<pcpp::UdpLayer>()->getSrcPort();
        dst_port = packet->getLayerOfType<pcpp::UdpLayer>()->getDstPort();

        pcpp::UdpLayer *udpLayer = packet->getLayerOfType<pcpp::UdpLayer>();
        pcpp::udphdr *udpHeader = udpLayer->getUdpHeader();
        
        // 获取UDP长度和负载长度
        len_udp = udpHeader->length;
        len_load = udpLayer->getLayerPayloadSize();
    }
    else if (packet->isPacketOfType(pcpp::ICMP))
    {
        protocol = 2; // ICMP协议
        // ICMP没有端口概念，端口字段不设置

        pcpp::IcmpLayer *icmpLayer = packet->getLayerOfType<pcpp::IcmpLayer>();
        pcpp::icmphdr *icmpHeader = icmpLayer->getIcmpHeader();

        // 获取ICMP类型和代码
        icmp_code = icmpHeader->code;
        icmp_type = icmpHeader->type;
    }
}
