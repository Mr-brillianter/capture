// TODO：移除不用的头文件 2.输出增加IP和端口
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
// 每条会话最多包数
#define MAX_SIZE_PAC_LEN 50
#define MAX_SIZE_UDP_LEN 50

enum protocol_trans{
    tcp,
    udp,
    icmp
};
// 提取出来的统一属性
struct attr_UniAttri
{
    uint32_t hashVal;
    pcpp::IPAddress SrcIP;
    pcpp::IPAddress DstIP;
    uint16_t  SrcPort;
    uint16_t  DstPort;
    protocol_trans Protocol;
    // timespec first_time;//首包时间:时间更大
    long first_time;//首包时间:68年 max

    std::vector<long long> time_seq;//时延序列
    std::vector<int> pac_len_seq;//包长序列
    std::vector<size_t> len_load_seq;//负载长度序列,bytes 

    //tcp标识序列
    std::vector<uint16_t> flag_fin_seq;
    std::vector<uint16_t> flag_syn_seq;
    std::vector<uint16_t> flag_rst_seq;
    std::vector<uint16_t> flag_psh_seq;
    std::vector<uint16_t> flag_ack_seq;
    std::vector<uint16_t> flag_urg_seq;
    std::vector<uint16_t> flag_ece_seq;
    std::vector<uint16_t> flag_cwr_seq;

    //udp标识序列
    std::vector<uint16_t> len_udp_seq;

    // 计算时间用的一个流的上个包时间
    timespec last_timestmap;
    void clear()
		{   
            first_time=0;
            SrcPort=0;
            DstPort = 0;

            // vec.clear();
		}
    void fullfill()
    {//调整并填充
        pac_len_seq.resize(MAX_SIZE_PAC_LEN,0);
        len_load_seq.resize(MAX_SIZE_PAC_LEN,0);

        // 下列的值本来应该比总包小
        flag_fin_seq.resize(MAX_SIZE_PAC_LEN,0);
        flag_syn_seq.resize(MAX_SIZE_PAC_LEN,0);
        flag_rst_seq.resize(MAX_SIZE_PAC_LEN,0);
        flag_psh_seq.resize(MAX_SIZE_PAC_LEN,0);
        flag_ack_seq.resize(MAX_SIZE_PAC_LEN,0);
        flag_urg_seq.resize(MAX_SIZE_PAC_LEN,0);
        flag_ece_seq.resize(MAX_SIZE_PAC_LEN,0);
        flag_cwr_seq.resize(MAX_SIZE_PAC_LEN,0);
        len_udp_seq.resize(MAX_SIZE_PAC_LEN,0);
    }
};

// 泛型
template<typename T>
void sequence_to_csv(const std::vector<T>& seq, std::ofstream& outputF) {
    for (const auto& val : seq) {
        outputF << val << ',';
    }
}

// timesepc结构体-差的绝对值
long long millisecondsDifference(const timespec& t1, const timespec& t2) {
    // 大小比较，交换(不需要，因为接收包都是先后顺序的)

    const timespec* later = &t1;
    const timespec* earlier = &t2;
    // if (t1.tv_sec < t2.tv_sec || (t1.tv_sec == t2.tv_sec && t1.tv_nsec < t2.tv_nsec)) {
        // later = &t2;
        // earlier = &t1;
    // }

    // 做差
    long long diffInNs = static_cast<long long>(later->tv_sec - earlier->tv_sec) * 1000000000LL + (later->tv_nsec - earlier->tv_nsec);
    return diffInNs / 1000000;  // 将纳秒转换为毫秒
}

class operator_UniAttr
{   
    private:
        //给定ID，查找 
        std::unordered_map<uint32_t, attr_UniAttri> m_FlowTable;
        std::vector<attr_UniAttri> attr_l;
       
    public:
        long long  packet_count =0;
        void haddle_packet(pcpp::Packet* packet)
        {
            // 根据一个包的五元组计算 会话ID
            packet_count++;
            uint32_t hashVal = pcpp::hash5Tuple(packet);
            timespec new_timestmap = packet->getRawPacket()->getPacketTimeStamp();
            // 如果是新会话
            if (m_FlowTable.find(hashVal) == m_FlowTable.end())
            {   
                // 清空表
                m_FlowTable[hashVal].clear();

                // 设定首包时间和五元组：
                m_FlowTable[hashVal].first_time = new_timestmap.tv_sec;
                m_FlowTable[hashVal].SrcIP = packet->getLayerOfType<pcpp::IPv4Layer>()->getSrcIPAddress() ;
                m_FlowTable[hashVal].DstIP = packet->getLayerOfType<pcpp::IPv4Layer>()->getDstIPAddress() ;
                if (packet->isPacketOfType(pcpp::TCP))
                {
                    m_FlowTable[hashVal].SrcPort = packet->getLayerOfType<pcpp::TcpLayer>()-> getSrcPort() ;
                    m_FlowTable[hashVal].DstPort = packet->getLayerOfType<pcpp::TcpLayer>()-> getDstPort() ;
                    m_FlowTable[hashVal].Protocol = tcp;
                }
                else if(packet->isPacketOfType(pcpp::UDP))
                {
                    m_FlowTable[hashVal].SrcPort = packet->getLayerOfType<pcpp::UdpLayer>()-> getSrcPort() ;
                    m_FlowTable[hashVal].DstPort = packet->getLayerOfType<pcpp::UdpLayer>()-> getDstPort() ;
                    m_FlowTable[hashVal].Protocol = udp;
                }
                else{
                    m_FlowTable[hashVal].Protocol = icmp;
                }

                // 更精确
                // m_FlowTable[hashVal].first_time = new_timestmap;
            }
            else{
                long long delta_time = millisecondsDifference(new_timestmap,m_FlowTable[hashVal].last_timestmap);
                m_FlowTable[hashVal].time_seq.push_back(delta_time);
            }
            m_FlowTable[hashVal].last_timestmap = new_timestmap;

            m_FlowTable[hashVal].hashVal = hashVal;

            // 如果是TCP包
            if (packet->isPacketOfType(pcpp::TCP))
            {
                pcpp::TcpLayer* tcpLayer = packet->getLayerOfType<pcpp::TcpLayer>();
                pcpp::tcphdr* tcpHeader = tcpLayer->getTcpHeader();
                // tcp标识
                m_FlowTable[hashVal].flag_fin_seq.push_back(tcpHeader->finFlag);
                m_FlowTable[hashVal].flag_syn_seq.push_back(tcpHeader->synFlag);
                m_FlowTable[hashVal].flag_rst_seq.push_back(tcpHeader->rstFlag);
                m_FlowTable[hashVal].flag_psh_seq.push_back(tcpHeader->pshFlag);
                m_FlowTable[hashVal].flag_ack_seq.push_back(tcpHeader->ackFlag);
                m_FlowTable[hashVal].flag_urg_seq.push_back(tcpHeader->urgFlag);
                m_FlowTable[hashVal].flag_ece_seq.push_back(tcpHeader->eceFlag);
                m_FlowTable[hashVal].flag_cwr_seq.push_back(tcpHeader->cwrFlag);
                // 另一种可能是加入所有头作为表征

                m_FlowTable[hashVal].len_load_seq.push_back(tcpLayer->getLayerPayloadSize()); //放入负载长度
            }// 如果是UDP包
            else if(packet->isPacketOfType(pcpp::UDP))
            {
                pcpp::UdpLayer* udpLayer = packet->getLayerOfType<pcpp::UdpLayer>();
                pcpp::udphdr* udpHeader = udpLayer->getUdpHeader();
                m_FlowTable[hashVal].len_udp_seq.push_back(udpHeader->length);
                m_FlowTable[hashVal].len_load_seq.push_back(udpLayer->getLayerPayloadSize()); //放入负载长度
            }
            else{
                std::cout<<"found neither udp nor tcp packet,icmp maybe."<<std::endl;//ICMP没有负载和标识
            }

            int packet_length = packet->getRawPacket()->getRawDataLen();// 获取包长度


            m_FlowTable[hashVal].pac_len_seq.push_back(packet_length);

        }
        
        
        
        void get_repr(){
            /*  get_repr：将map转换为list */
            for (auto& pair : m_FlowTable) {
                pair.second.fullfill();
                attr_l.push_back(pair.second);
            }
        }


        void to_csv(std::string filename = "output.csv")
        {   //写入文件

            get_repr();
            
            // CSV文件操作
            std::ofstream outputFile(filename);
            if (!outputFile.is_open()) {
                std::cerr << "Failed to open output file." << std::endl;
                return;
            }
            else{
                // 遍历unordered_map并写入每个值
                for (const auto& item : attr_l) {
                    // 写入hash和五元组
                    outputFile << item.hashVal << ',';
                    outputFile << item.SrcIP.toString() << ',';
                    outputFile << item.DstIP.toString() << ',';
                    outputFile << item.SrcPort << ',';
                    outputFile << item.DstPort << ',';
                    outputFile << item.Protocol << ',';
                    
                    for (const auto& len : item.pac_len_seq) {
                        outputFile << len << ',';
                    }
                    // sequence_to_csv(item.pac_len_seq,outputFile);
                    // flag-tcp
                    sequence_to_csv(item.flag_fin_seq,outputFile);
                    sequence_to_csv(item.flag_syn_seq,outputFile);
                    sequence_to_csv(item.flag_rst_seq,outputFile);
                    sequence_to_csv(item.flag_psh_seq,outputFile);
                    sequence_to_csv(item.flag_ack_seq,outputFile);
                    sequence_to_csv(item.flag_urg_seq,outputFile);
                    sequence_to_csv(item.flag_ece_seq,outputFile);
                    sequence_to_csv(item.flag_cwr_seq,outputFile);
                    // 
                    sequence_to_csv(item.len_udp_seq,outputFile);
                    sequence_to_csv(item.len_load_seq,outputFile);
                    outputFile << '\n';
                    }

            // 关闭文件
            outputFile.close();
            }

        }
};
    





