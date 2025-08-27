/**
 * @file flowUniAttr.h
 * @brief 网络流量分析的流统一属性
 * @details 从分支all_flow_level operatorUniAttr.h修改而来。此文件定义了以统一方式处理网络流属性的结构和类。
 *          它提供了从网络包中提取、存储和导出流级统计信息的功能。
 * @author 网络流量分析团队
 * @date 2024
 * @version 1.0
 */

#pragma once

#include <vector>
#include <unordered_map>
#include <functional>
#include <sstream>
#include "TcpLayer.h"
#include <UdpLayer.h>
#include "IPv4Layer.h"
#include "PayloadLayer.h"
#include "PacketUtils.h"
#include "SystemUtils.h"
#include <ctime>
#include<fstream> 
#include <headers/unifiedPacketAttr.h>

/**
 * @def MAX_SIZE_PAC_LEN
 * @brief 每个流会话的最大包数
 * @details 定义单个网络流可以存储的包数量上限，以防止过度内存使用
 */
#define MAX_SIZE_PAC_LEN 100

/**
 * @struct flowUniAttr
 * @brief 存储网络流统一属性的结构体
 * @details 此结构包含从属于同一网络流的包中提取的所有相关属性，
 *          包括IP头部、传输层信息和协议特定数据。所有uint8类型都转换为
 *          uint16以防止写入CSV文件时的类型问题。
 */
struct flowUniAttr
{
    // 流标识信息
    uint32_t hash_val;          /**< @brief 流标识的哈希值 */
    std::string src_ip;         /**< @brief 源IP地址 */
    std::string dst_ip;         /**< @brief 目标IP地址 */
    uint16_t protocol;          /**< @brief 传输层协议类型（TCP=0, UDP=1, ICMP=2） */
    uint16_t src_port;          /**< @brief 源端口号（ICMP不适用） */
    uint16_t dst_port;          /**< @brief 目标端口号（ICMP不适用） */
    size_t packet_count = 0;    /**< @brief 此流中的包数量 */
    
    // 通用包属性（按包到达顺序排列的序列）
    std::vector<uint32_t> packet_len;   /**< @brief 包长度序列 */
    std::vector<uint32_t> tv_sec;       /**< @brief 时间戳秒数序列 */
    std::vector<uint32_t> tv_nsec;      /**< @brief 时间戳纳秒数序列 */
    
    // IPv4层属性
    std::vector<uint16_t> ttl;          /**< @brief 生存时间值序列 */
    std::vector<uint16_t> tos;          /**< @brief 服务类型值序列 */
    std::vector<uint16_t> id;           /**< @brief IP标识值序列 */
    std::vector<uint16_t> offset;       /**< @brief 片偏移值序列 */
    std::vector<uint16_t> protocol_ip;  /**< @brief IP协议值序列 */
    
    // 传输层通用属性
    std::vector<uint16_t> len_load;     /**< @brief 负载长度序列 */
    std::vector<uint32_t> ack_num;      /**< @brief 确认号序列（仅TCP） */
    std::vector<uint32_t> seq_num;      /**< @brief 序列号序列（仅TCP） */
    
    // TCP特定属性
    std::vector<uint16_t> flag;         /**< @brief TCP标志值序列 */
    std::vector<uint16_t> window;       /**< @brief TCP窗口大小序列 */
    
    // UDP特定属性
    std::vector<uint16_t> len_udp;      /**< @brief UDP长度值序列 */
    
    // ICMP特定属性
    std::vector<uint16_t> icmp_type;    /**< @brief ICMP类型值序列 */
    std::vector<uint16_t> icmp_code;    /**< @brief ICMP代码值序列 */

    /**
     * @brief 清空所有流数据
     * @details 将流结构重置为初始状态
     * @note 当前实现为空函数
     */
    void clear()
    {
        // TODO: 实现清空所有向量并重置计数器
    }

    /**
     * @brief 调整流数据数组大小
     * @details 截断超过最大长度的数组，并在需要时用零填充
     * @note 当前实现为空函数
     */
    void resize()
    {
        // TODO: 截断长度超过MAX_SIZE_PAC_LEN的数组并用零填充
    }
};

/**
 * @brief 将向量序列转换为CSV格式的模板函数
 * @tparam T 向量中元素的类型
 * @param seq 要转换的向量序列
 * @param outputF 写入CSV数据的输出文件流
 * @details 将向量的每个元素后跟逗号写入输出流
 */
template<typename T>
void sequence_to_csv(const std::vector<T>& seq, std::ofstream& outputF) {
    for (const auto& val : seq) {
        outputF << val << ',';
    }
}

/**
 * @class operator_UniAttr
 * @brief 处理网络包并提取流级属性的类
 * @details 此类维护网络流的哈希表，处理传入的包以提取和存储每个流的统一属性。
 *          它提供将收集的数据导出为CSV格式的功能。
 */
class operator_UniAttr
{   
    private:
        /**
         * @brief 将流哈希值映射到流属性的哈希表
         * @details 使用哈希值作为键来快速定位和更新流统计信息
         */
        std::unordered_map<uint32_t, flowUniAttr> m_FlowTable;
        
    public:
        /**
         * @brief 此操作器处理的总包数
         * @details 跟踪所有流中处理的包总数
         */
        long long packet_count = 0;
        
        /**
         * @brief 处理单个网络包
         * @param packet 要处理的包的指针
         * @details 从包中提取统一属性并更新哈希表中相应的流条目。
         *          如果这是新流的第一个包，则创建新的流条目。
         *          忽略已达到最大包数的流中的包。
         */
        void handle_packet(pcpp::Packet* packet)
        {
            // 根据包的五元组计算会话ID
            packet_count++;
            unifiedPacketAttr packet_attr(packet);  // 解析包以获取统一属性

            uint32_t hashVal = packet_attr.hash_val;
            if (m_FlowTable.find(hashVal) == m_FlowTable.end())   // 新会话 - 流的第一个包
            {   
                m_FlowTable[hashVal].clear();

                // 用五元组信息初始化流
                m_FlowTable[hashVal].hash_val = hashVal;
                m_FlowTable[hashVal].src_ip = packet_attr.src_ip ;
                m_FlowTable[hashVal].dst_ip = packet_attr.dst_ip;
                m_FlowTable[hashVal].src_port = packet_attr.src_port;
                m_FlowTable[hashVal].dst_port = packet_attr.dst_port;
                m_FlowTable[hashVal].protocol = packet_attr.protocol;
            }
            
            // 如果流已达到最大包数，则跳过处理
            if (m_FlowTable[hashVal].packet_count >= MAX_SIZE_PAC_LEN)
            {
                return;
            }
            
            // 用包属性更新流统计信息
            m_FlowTable[hashVal].packet_count++;

            m_FlowTable[hashVal].packet_len.push_back(packet_attr.packet_len);
            m_FlowTable[hashVal].tv_sec.push_back(packet_attr.tv_sec);
            m_FlowTable[hashVal].tv_nsec.push_back(packet_attr.tv_nsec);
            m_FlowTable[hashVal].ttl.push_back(packet_attr.ttl);
            m_FlowTable[hashVal].tos.push_back(packet_attr.tos);
            m_FlowTable[hashVal].id.push_back(packet_attr.id);
            m_FlowTable[hashVal].offset.push_back(packet_attr.offset);
            m_FlowTable[hashVal].protocol_ip.push_back(packet_attr.protocol_ip);
            m_FlowTable[hashVal].len_load.push_back(packet_attr.len_load);
            m_FlowTable[hashVal].ack_num.push_back(packet_attr.ack_num);
            m_FlowTable[hashVal].seq_num.push_back(packet_attr.seq_num);
            m_FlowTable[hashVal].flag.push_back(packet_attr.flag);
            m_FlowTable[hashVal].window.push_back(packet_attr.window);
            m_FlowTable[hashVal].len_udp.push_back(packet_attr.len_udp);
            m_FlowTable[hashVal].icmp_type.push_back(packet_attr.icmp_type);
            m_FlowTable[hashVal].icmp_code.push_back(packet_attr.icmp_code);
        }

        /**
         * @brief 将流数据导出为CSV格式
         * @param outputFile 写入CSV数据的输出文件流
         * @param tag 附加在每行末尾的标签字符串
         * @details 将所有达到最大包数的流导出为CSV格式。
         *          每行包含流的五元组，后跟所有属性序列。
         *          仅处理包数 >= MAX_SIZE_PAC_LEN 的流以过滤掉非常短的流。
         */
        void to_csv(std::ofstream& outputFile, const std::string& tag)
        {
            // 收集满足最小包数要求的流
            std::vector<flowUniAttr> attr_l;

            for (auto& pair : m_FlowTable) {
                if (pair.second.packet_count >= MAX_SIZE_PAC_LEN) // 过滤掉非常短的流
                {
                    pair.second.resize();
                    attr_l.push_back(pair.second);
                }
            }
            
            // 将每个符合条件的流写入CSV
            for (const auto& item : attr_l) {
                // 写入哈希值和五元组
                outputFile << item.hash_val << ',';
                outputFile << item.src_ip << ',';
                outputFile << item.dst_ip << ',';
                outputFile << item.src_port << ',';
                outputFile << item.dst_port << ',';
                outputFile << item.protocol << ',';
                
                // 写入所有属性序列
                sequence_to_csv(item.packet_len, outputFile);
                sequence_to_csv(item.tv_sec, outputFile);
                sequence_to_csv(item.tv_nsec, outputFile);
                sequence_to_csv(item.ttl, outputFile);
                sequence_to_csv(item.tos, outputFile);
                sequence_to_csv(item.id, outputFile);
                sequence_to_csv(item.offset, outputFile);
                sequence_to_csv(item.protocol_ip, outputFile);
                sequence_to_csv(item.len_load, outputFile);
                sequence_to_csv(item.ack_num, outputFile);
                sequence_to_csv(item.seq_num, outputFile);
                sequence_to_csv(item.flag, outputFile);
                sequence_to_csv(item.window, outputFile);
                sequence_to_csv(item.len_udp, outputFile);
                sequence_to_csv(item.icmp_type, outputFile);
                sequence_to_csv(item.icmp_code, outputFile);
                outputFile << tag << '\n'; // 每行以标签和换行符结束
            }
        }
};
