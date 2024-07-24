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

// 最大队列长度（调整以获得最佳速度）
#define MAX_QUEUE_LENGTH 20000
// 包统一属性的长度，用于预分配模板字符串长度
#define PAC_UNI_ATTR_LEN 44

using namespace clickhouse;

// 包统一属性基类,表征了ipv4的IP到传输层大多好用的属性
class unifiedPacketAttr
{
public:
    uint32_t hash_val;  // 五元组计算的流ID
    uint32_t packet_len;     // 包长度
    timespec timestamp; // 时间戳
    uint32_t tv_sec;
    uint32_t tv_nsec;
    std::string src_ip; // 源ip
    std::string dst_ip; // 目的ip

    // ipv4 属性
    uint8_t ttl;         // 生存时间
    uint8_t tos;         // 服务类型
    uint16_t id;         // 标识
    uint16_t offset;     // 偏移
    uint8_t protocol_ip; // ip包类型

    // 传输层通用属性
    uint8_t protocol;       // 传输层协议类型tcp,udp,icmp,0,1,2
    uint16_t len_load;      // 负载长度
    uint16_t src_port;      // 源端口,icmp没有
    uint16_t dst_port;      // 目的端口,icmp没有
    uint32_t ack_num;       // 确认号，udp没有
    uint32_t seq_num;  // 序列号，udp没有

    // tcp属性
    uint16_t flag;        // 标志位
    uint16_t window; // 窗口大小

    // udp属性
    uint16_t len_udp;// udp长度

    // icmp属性
    uint8_t icmp_type; // icmp类型
    uint8_t icmp_code; // icmp代码

    unifiedPacketAttr(pcpp::Packet *packet); // 构造函数
    ~unifiedPacketAttr(){};                  // 析构函数
};

// 构造函数
unifiedPacketAttr::unifiedPacketAttr(pcpp::Packet *packet)
{
    // 根据一个包的五元组，计算流ID
    hash_val = pcpp::hash5Tuple(packet);
    // 获取包长度int->uint32_t
    packet_len = static_cast<uint32_t>(packet->getRawPacket()->getRawDataLen());
    // 获取时间戳
    timestamp = packet->getRawPacket()->getPacketTimeStamp();
    tv_sec = timestamp.tv_sec;
    tv_nsec = timestamp.tv_nsec;

    // 获取包的五元组，存起来便于检索
    src_ip = packet->getLayerOfType<pcpp::IPv4Layer>()->getSrcIPAddress().toString();
    dst_ip = packet->getLayerOfType<pcpp::IPv4Layer>()->getDstIPAddress().toString();

    if (packet->isPacketOfType(pcpp::TCP))
    {
        protocol = 0;
        pcpp::TcpLayer *tcpLayer = packet->getLayerOfType<pcpp::TcpLayer>();
        pcpp::tcphdr *tcpHeader = tcpLayer->getTcpHeader();
        src_port = packet->getLayerOfType<pcpp::TcpLayer>()->getSrcPort();
        dst_port = packet->getLayerOfType<pcpp::TcpLayer>()->getDstPort();
        flag = 0x00;
        flag = (tcpHeader->finFlag << 7) | (tcpHeader->synFlag << 6) | (tcpHeader->rstFlag << 5) | (tcpHeader->pshFlag << 4) | (tcpHeader->ackFlag << 3) | (tcpHeader->urgFlag << 2) | (tcpHeader->eceFlag << 1) | (tcpHeader->cwrFlag << 0);
        seq_num = tcpHeader->sequenceNumber;
        ack_num = tcpHeader->ackNumber;
        len_load = tcpLayer->getLayerPayloadSize();
        window = tcpHeader->windowSize;
    }
    else if (packet->isPacketOfType(pcpp::UDP))
    {
        src_port = packet->getLayerOfType<pcpp::UdpLayer>()->getSrcPort();
        dst_port = packet->getLayerOfType<pcpp::UdpLayer>()->getDstPort();
        protocol = 1;

        pcpp::UdpLayer *udpLayer = packet->getLayerOfType<pcpp::UdpLayer>();
        pcpp::udphdr *udpHeader = udpLayer->getUdpHeader();
        len_udp = udpHeader->length;
        len_load = udpLayer->getLayerPayloadSize(); // 放入负载长度
    }
    else if (packet->isPacketOfType(pcpp::ICMP))
    {
        // src_port = 0; // no use
        // dst_port = 0;
        protocol = 2;

        pcpp::IcmpLayer *icmpLayer = packet->getLayerOfType<pcpp::IcmpLayer>();
        pcpp::icmphdr *icmpHeader = icmpLayer->getIcmpHeader();

        icmp_code = icmpHeader->code;
        icmp_type = icmpHeader->type;
    }
}
// http\dns\ssl

// 包处理类回调：统计、批量存入
class packet_handler
{
private:
    int queue_len; 
    std::string table_prefix;
    Client client;
    
    std::shared_ptr<ColumnUInt32> col_hash_val;
    std::shared_ptr<ColumnInt32> col_packet_len;//type to be confirmed
    std::shared_ptr<ColumnUInt32> col_tv_sec;       //type to be confirmed
    std::shared_ptr<ColumnUInt32> col_tv_nsec;
    std::shared_ptr<ColumnString> col_src_ip;
    std::shared_ptr<ColumnString> col_dst_ip;
    std::shared_ptr<ColumnUInt8> col_ttl;
    std::shared_ptr<ColumnUInt8> col_tos;
    std::shared_ptr<ColumnUInt16> col_id;
    std::shared_ptr<ColumnUInt16> col_offset;
    std::shared_ptr<ColumnUInt8> col_protocol_ip;
    std::shared_ptr<ColumnUInt8> col_protocol;
    std::shared_ptr<ColumnUInt16> col_len_load;
    std::shared_ptr<ColumnUInt16> col_src_port;
    std::shared_ptr<ColumnUInt16> col_dst_port;
    std::shared_ptr<ColumnUInt32> col_ack_num;
    std::shared_ptr<ColumnUInt32> col_seq_num;
    std::shared_ptr<ColumnUInt16> col_flag;
    std::shared_ptr<ColumnUInt16> col_window;
    std::shared_ptr<ColumnUInt16> col_len_udp;
    std::shared_ptr<ColumnUInt8> col_icmp_type;
    std::shared_ptr<ColumnUInt8> col_icmp_code;
public:
    // long long packet_count; // 已处理的包个数
    packet_handler(std::string tb_prefix = ""):table_prefix(tb_prefix),client((ClientOptions().SetHost("localhost")))//构造函数
    {
        col_hash_val    = std::make_shared<ColumnUInt32>();
        col_packet_len  =std::make_shared<ColumnInt32>();
        col_tv_sec      = std::make_shared<ColumnUInt32>();
        col_tv_nsec     =std::make_shared<ColumnUInt32>();
        col_src_ip      =std::make_shared<ColumnString>();
        col_dst_ip      =std::make_shared<ColumnString>();
        col_ttl         =std::make_shared<ColumnUInt8>();
        col_tos         =std::make_shared<ColumnUInt8>();
        col_id          =std::make_shared<ColumnUInt16>();
        col_offset      =std::make_shared<ColumnUInt16>();
        col_protocol_ip =std::make_shared<ColumnUInt8>();
        col_protocol     =std::make_shared<ColumnUInt8>();
        col_len_load     =std::make_shared<ColumnUInt16>();
        col_src_port     =std::make_shared<ColumnUInt16>();
        col_dst_port     =std::make_shared<ColumnUInt16>();
        col_ack_num     =std::make_shared<ColumnUInt32>();
        col_seq_num     =std::make_shared<ColumnUInt32>();
        col_flag       =std::make_shared<ColumnUInt16>();
        col_window     =std::make_shared<ColumnUInt16>();
        col_len_udp    =std::make_shared<ColumnUInt16>();
        col_icmp_type  =std::make_shared<ColumnUInt8>();
        col_icmp_code  =std::make_shared<ColumnUInt8>();
    };
    ~packet_handler() {
        if(queue_len!=0) send2db();  // 线程池销毁时执行
    }
    //处理函数
    void haddle_packet(pcpp::Packet *packet)
    {
        // packet_count++;
        queue_len++;

        unifiedPacketAttr packet_attr(packet);
        col_hash_val->Append(packet_attr.hash_val);
        col_packet_len->Append(packet_attr.packet_len);
        col_tv_sec->Append(packet_attr.tv_sec);
        col_tv_nsec->Append(packet_attr.tv_nsec);
        col_src_ip->Append(packet_attr.src_ip);
        col_dst_ip->Append(packet_attr.dst_ip);
        col_ttl->Append(packet_attr.ttl);
        col_tos->Append(packet_attr.tos);
        col_id->Append(packet_attr.id);
        col_offset->Append(packet_attr.offset);
        col_protocol_ip->Append(packet_attr.protocol_ip);
        col_protocol->Append(packet_attr.protocol);
        col_len_load->Append(packet_attr.len_load);
        col_src_port->Append(packet_attr.src_port);
        col_dst_port->Append(packet_attr.dst_port);
        col_ack_num->Append(packet_attr.ack_num);
        col_seq_num->Append(packet_attr.seq_num);
        col_flag->Append(packet_attr.flag);
        col_window->Append(packet_attr.window);
        col_len_udp->Append(packet_attr.len_udp);
        col_icmp_type->Append(packet_attr.icmp_type);
        col_icmp_code->Append(packet_attr.icmp_code);
        if (queue_len >= MAX_QUEUE_LENGTH) // 如果达到一定数量，就批量存入db
        {
            send2db();
            flush();
            queue_len = 0;
        }
    }
    void flush()
    {
        col_hash_val   ->Clear();
        col_packet_len ->Clear();
        col_tv_sec     ->Clear();
        col_tv_nsec    ->Clear();
        col_src_ip     ->Clear();
        col_dst_ip     ->Clear();
        col_ttl        ->Clear();
        col_tos        ->Clear();
        col_id         ->Clear();
        col_offset     ->Clear();
        col_protocol_ip->Clear();
        col_protocol   ->Clear();
        col_len_load   ->Clear();
        col_src_port   ->Clear();
        col_dst_port   ->Clear();
        col_ack_num    ->Clear();
        col_seq_num    ->Clear();
        col_flag       ->Clear();
        col_window     ->Clear();
        col_len_udp    ->Clear();
        col_icmp_type  ->Clear();
        col_icmp_code  ->Clear();
    };
    void send2db()
    { // 送到数据库
        Block block;
        block.AppendColumn("hashVal",       col_hash_val   );
        block.AppendColumn("packetLen",     col_packet_len );
        block.AppendColumn("tvSec",         col_tv_sec     );
        block.AppendColumn("tvNsec",        col_tv_nsec    );
        block.AppendColumn("srcIp",         col_src_ip     );
        block.AppendColumn("dstIp",         col_dst_ip     );
        block.AppendColumn("ttl",           col_ttl        );
        block.AppendColumn("tos",           col_tos        );
        block.AppendColumn("id",            col_id         );
        block.AppendColumn("offset",        col_offset     );
        block.AppendColumn("protocolIP",    col_protocol_ip);
        block.AppendColumn("protocol",      col_protocol   );
        block.AppendColumn("lenLoad",       col_len_load   );
        block.AppendColumn("srcPort",       col_src_port   );
        block.AppendColumn("dstPort",       col_dst_port   );
        block.AppendColumn("ackNum",        col_ack_num    );
        block.AppendColumn("seqNum",        col_seq_num    );
        block.AppendColumn("flag",          col_flag       );
        block.AppendColumn("window",        col_window     );
        block.AppendColumn("lenUdp",        col_len_udp    );
        block.AppendColumn("icmpType",      col_icmp_type  );
        block.AppendColumn("icmpCode",      col_icmp_code  );

        //其他表
        Block block_src_ip;
        block_src_ip.AppendColumn("srcIp",col_src_ip);
        // //block_ip.AppendColumn("Ip",col_dst_ip);
        block_src_ip.AppendColumn("hashVal",col_hash_val);

        Block block_protocol;
        block_protocol.AppendColumn("protocol",col_protocol);
        block_protocol.AppendColumn("hashVal",col_hash_val);
        try
        {
            client.Insert("default."+table_prefix+"_packets", block);
        }
        catch(const std::exception& e)
        {
            std::cerr <<"Insert failue.retrying... error msg:" <<e.what() << '\n';
            try
            {
                client.ResetConnection();
                client.Insert("default."+table_prefix+"_packets", block);
            }
            catch(const std::exception& e) {
                std::cerr<<"insert block failed!"<<std::endl;
            }
        }
        try
        {
            client.Insert("src_ip_hash_table", block_src_ip);
        }
        catch(const std::exception& e)
        {
            std::cerr <<"Insert failue.retrying... error msg:" <<e.what() << '\n';
            try
            {
                client.ResetConnection();
                client.Insert("src_ip_hash_table", block_src_ip);
            }
            catch(const std::exception& e)
            {
                // std::this_thread::sleep_for(std::chrono::milliseconds(5));
                std::cerr <<"Insert failue and drop .error msg:" <<e.what() << '\n';
            }
        }

        try
        {
            client.Insert("protocol_hash_table", block_protocol);
        }
        catch(const std::exception& e)
        {
            std::cerr <<"Insert failue.retrying... error msg:" <<e.what() << '\n';
            try
            {
                client.ResetConnection();
                client.Insert("protocol_hash_table", block_protocol);
            }
            catch(const std::exception& e)
            {
                // std::this_thread::sleep_for(std::chrono::milliseconds(5));
                std::cerr <<"Insert failue and drop .error msg:" <<e.what() << '\n';
            }
        }
    };
    // 获取包个数:多线程计数不准确
    // void get_packet_num()
    // {
    //     std::cout << "\r存放包数： " << packet_count;
    //     // std::cout << "存放包数： " << packet_count<< std::this_thread::get_id()<<std::endl;
    //     std::cout.flush(); 
    // };
};