/**
 * @file packet_handler.h
 * @brief 网络包处理器
 * @details 此文件定义了用于处理网络包的类和函数，包括包统计、批量存储到ClickHouse数据库
 *          以及HTTP统计信息的收集和导出功能。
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
#include<string>
#include <clickhouse/client.h>
#include <headers/unifiedPacketAttr.h>
#include <headers/HttpStatsCollector.h>

/**
 * @def MAX_QUEUE_LENGTH
 * @brief 最大队列长度（调整以获得最佳速度）
 * @details 定义批量处理的包数量阈值，达到此数量时触发数据库写入操作
 */
#define MAX_QUEUE_LENGTH 20000

/**
 * @def WRITE_STAT_LINE
 * @brief 写入统计行的宏定义
 * @param description 统计项描述
 * @param counter 统计计数器
 * @param measurement 测量单位
 * @details 用于格式化输出统计信息到文件的宏
 */
#define WRITE_STAT_LINE(description, counter, measurement) \
		file<< description \
            << ','\
			<< counter \
            << ','\
			<<measurement<< std::endl;

using namespace clickhouse;

/**
 * @brief 将HTTP统计摘要写入文件
 * @param collector HTTP统计收集器的引用
 * @param filename 输出文件名
 * @details 将HTTP统计信息以CSV格式写入指定文件，包括包数量、流数量、
 *          事务数量、数据量等各种统计指标
 */
void StatsSummary2File(HttpStatsCollector& collector,std::string filename)
{
    std::ofstream file(filename);
    if (!file.is_open()) {
        std::cerr << "Failed to open file: " << filename << std::endl;
        exit ;
    }
    WRITE_STAT_LINE("Sample time", collector.getGeneralStats().sampleTime, "Seconds");
    WRITE_STAT_LINE("Number of HTTP packets", collector.getGeneralStats().numOfHttpPackets, "Packets");
    WRITE_STAT_LINE("Rate of HTTP packets", collector.getGeneralStats().httpPacketRate.totalRate, "Packets/sec");
    WRITE_STAT_LINE("Number of HTTP flows", collector.getGeneralStats().numOfHttpFlows, "Flows");
    WRITE_STAT_LINE("Rate of HTTP flows", collector.getGeneralStats().httpFlowRate.totalRate, "Flows/sec");
    WRITE_STAT_LINE("Number of HTTP pipelining flows", collector.getGeneralStats().numOfHttpPipeliningFlows, "Flows");
    WRITE_STAT_LINE("Number of HTTP transactions", collector.getGeneralStats().numOfHttpTransactions, "Transactions");
    WRITE_STAT_LINE("Rate of HTTP transactions", collector.getGeneralStats().httpTransactionsRate.totalRate, "Transactions/sec");
    WRITE_STAT_LINE("Total HTTP data", collector.getGeneralStats().amountOfHttpTraffic, "Bytes");
    WRITE_STAT_LINE("Rate of HTTP data", collector.getGeneralStats().httpTrafficRate.totalRate, "Bytes/sec");
    WRITE_STAT_LINE("Average packets per flow", collector.getGeneralStats().averageNumOfPacketsPerFlow, "Packets");
    WRITE_STAT_LINE("Average transactions per flow", collector.getGeneralStats().averageNumOfHttpTransactionsPerFlow, "Transactions");
    WRITE_STAT_LINE("Average data per flow", collector.getGeneralStats().averageAmountOfDataPerFlow, "Bytes");

    WRITE_STAT_LINE("Number of HTTP requests", collector.getRequestStats().numOfMessages, "Requests");
    WRITE_STAT_LINE("Rate of HTTP requests", collector.getRequestStats().messageRate.totalRate, "Requests/sec");
    WRITE_STAT_LINE("Total data in headers", collector.getRequestStats().totalMessageHeaderSize, "Bytes");
    WRITE_STAT_LINE("Average header size", collector.getRequestStats().averageMessageHeaderSize, "Bytes");

    WRITE_STAT_LINE("Number of HTTP responses", collector.getResponseStats().numOfMessages, "Responses");
    WRITE_STAT_LINE("Rate of HTTP responses", collector.getResponseStats().messageRate.totalRate, "Responses/sec");
    WRITE_STAT_LINE("Total data in headers", collector.getResponseStats().totalMessageHeaderSize, "Bytes");
    WRITE_STAT_LINE("Average header size", collector.getResponseStats().averageMessageHeaderSize, "Bytes");
    WRITE_STAT_LINE("Num of responses with content-length", collector.getResponseStats().numOfMessagesWithContentLength, "Responses");
    WRITE_STAT_LINE("Total body size (may be compressed)", collector.getResponseStats().totalContentLengthSize, "Bytes");
    WRITE_STAT_LINE("Average body size", collector.getResponseStats().averageContentLengthSize, "Bytes");
    file.close();
}

/**
 * @class packet_handler
 * @brief 包处理类回调：统计、批量存入
 * @details 此类负责处理网络包，收集统计信息，并批量存储到ClickHouse数据库。
 *          包含各种网络层的数据列以及HTTP统计收集功能。
 */
class packet_handler
{
private:
    int queue_len;                                          /**< @brief 当前队列长度 */
    std::string table_prefix;                               /**< @brief 数据库表前缀 */
    Client client;                                          /**< @brief ClickHouse客户端 */
    
    // ClickHouse数据列定义
    std::shared_ptr<ColumnUInt32> col_hash_val;             /**< @brief 哈希值列 */
    std::shared_ptr<ColumnInt32> col_packet_len;            /**< @brief 包长度列（类型待确认） */
    std::shared_ptr<ColumnUInt32> col_tv_sec;               /**< @brief 时间戳秒数列（类型待确认） */
    std::shared_ptr<ColumnUInt32> col_tv_nsec;              /**< @brief 时间戳纳秒数列 */
    std::shared_ptr<ColumnString> col_src_ip;               /**< @brief 源IP地址列 */
    std::shared_ptr<ColumnString> col_dst_ip;               /**< @brief 目标IP地址列 */
    std::shared_ptr<ColumnUInt8> col_ttl;                   /**< @brief TTL列 */
    std::shared_ptr<ColumnUInt8> col_tos;                   /**< @brief TOS列 */
    std::shared_ptr<ColumnUInt16> col_id;                   /**< @brief IP标识列 */
    std::shared_ptr<ColumnUInt16> col_offset;               /**< @brief 片偏移列 */
    std::shared_ptr<ColumnUInt8> col_protocol_ip;           /**< @brief IP协议列 */
    std::shared_ptr<ColumnUInt8> col_protocol;              /**< @brief 传输层协议列 */
    std::shared_ptr<ColumnUInt16> col_len_load;             /**< @brief 负载长度列 */
    std::shared_ptr<ColumnUInt16> col_src_port;             /**< @brief 源端口列 */
    std::shared_ptr<ColumnUInt16> col_dst_port;             /**< @brief 目标端口列 */
    std::shared_ptr<ColumnUInt32> col_ack_num;              /**< @brief 确认号列 */
    std::shared_ptr<ColumnUInt32> col_seq_num;              /**< @brief 序列号列 */
    std::shared_ptr<ColumnUInt16> col_flag;                 /**< @brief 标志位列 */
    std::shared_ptr<ColumnUInt16> col_window;               /**< @brief 窗口大小列 */
    std::shared_ptr<ColumnUInt16> col_len_udp;              /**< @brief UDP长度列 */
    std::shared_ptr<ColumnUInt8> col_icmp_type;             /**< @brief ICMP类型列 */
    std::shared_ptr<ColumnUInt8> col_icmp_code;             /**< @brief ICMP代码列 */
    HttpStatsCollector collector;                           /**< @brief HTTP统计收集器 */

public:
    /**
     * @brief 构造函数
     * @param tb_prefix 数据库表前缀，默认为空字符串
     * @details 初始化所有ClickHouse数据列和HTTP统计收集器，
     *          建立与本地ClickHouse数据库的连接
     */
    packet_handler(std::string tb_prefix = ""):table_prefix(tb_prefix),client((ClientOptions().SetHost("localhost")))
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
        HttpStatsCollector collector();
    };

    /**
     * @brief 析构函数
     * @details 线程池销毁时执行，如果队列中还有数据则发送到数据库
     */
    ~packet_handler() {
        if(queue_len!=0) send2db();  // 线程池销毁时执行
    }

    /**
     * @brief 处理函数
     * @param packet 要处理的网络包指针
     * @details 解析包的各种属性并添加到相应的数据列中，收集HTTP统计信息。
     *          当队列达到最大长度时，批量发送数据到数据库并清空队列。
     */
    void handle_packet(pcpp::Packet *packet)
    {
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
        collector.collectStats(packet);
        
        if (queue_len >= MAX_QUEUE_LENGTH) // 如果达到一定数量，就批量存入db
        {
            send2db();
            flush();
            queue_len = 0;
            StatsSummary2File(collector,"/home/njust/program/example-app/stats.txt");
            collector.clear();
        }
    }

    /**
     * @brief 清空所有数据列
     * @details 清空所有ClickHouse数据列的内容，为下一批数据做准备
     */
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

    /**
     * @brief 发送数据到数据库
     * @details 将收集的包数据批量插入到ClickHouse数据库的多个表中，
     *          包括主包表、源IP哈希表和协议哈希表。包含错误处理和重试机制。
     */
    void send2db()
    { 
        // 构建主数据块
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

        // 构建源IP表数据块
        Block block_src_ip;
        block_src_ip.AppendColumn("srcIp",col_src_ip);
        block_src_ip.AppendColumn("hashVal",col_hash_val);

        // 构建协议表数据块
        Block block_protocol;
        block_protocol.AppendColumn("protocol",col_protocol);
        block_protocol.AppendColumn("hashVal",col_hash_val);

        // 插入主包表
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

        // 插入源IP哈希表
        try
        {
            client.Insert("_src_ip_hash_table", block_src_ip);
        }
        catch(const std::exception& e)
        {
            std::cerr <<"Insert failue.retrying... error msg:" <<e.what() << '\n';
            try
            {
                client.ResetConnection();
                client.Insert("_src_ip_hash_table", block_src_ip);
            }
            catch(const std::exception& e)
            {
                std::cerr <<"Insert failue and drop .error msg:" <<e.what() << '\n';
            }
        }

        // 插入协议哈希表
        try
        {
            client.Insert("_protocol_hash_table", block_protocol);
        }
        catch(const std::exception& e)
        {
            std::cerr <<"Insert failue.retrying... error msg:" <<e.what() << '\n';
            try
            {
                client.ResetConnection();
                client.Insert("_protocol_hash_table", block_protocol);
            }
            catch(const std::exception& e)
            {
                std::cerr <<"Insert failue and drop .error msg:" <<e.what() << '\n';
            }
        }
    };
};
