// TODO：移除不用的头文件
#pragma once

#include <vector>
#include <unordered_map>
#include <functional>
#include <sstream>
#include "TcpLayer.h"
#include "IPv4Layer.h"
#include "PayloadLayer.h"
#include "PacketUtils.h"
#include "SystemUtils.h"

// 每条会话最多包数
#define max_cnt_pac_per_session 50

// 提取出来的属性
struct attr_UniAttri
{
    // xx first_time;//首包时间
    // std::vector<xx> time_seq;//时延序列
    std::vector<int> len_seq(max_cnt_pac_per_session,0);//包长序列
    std::vector<uint16_t> flag_tcp_seq(max_cnt_pac_per_session,0);//tcp标识序列
    std::vector<int> flag_udp_seq(max_cnt_pac_per_session,0);//udp标识序列
    std::vector<size_t> len_load_seq(max_cnt_pac_per_session,0);//负载长度序列,bytes 
    void clear()
		{   
            // first_time=0;
            // vec.clear();
		}
    void fullfil()
    {//调整并填充
        len_seq.resize(50,0);
        flag_tcp_seq.resize(50,0);
        flag_udp_seq.resize(50,0);
        len_load_seq.resize(50,0);
    }
};



class operator_UniAttr
{   
    private:
        //给定ID，查找 
        std::unordered_map<uint32_t, attr_UniAttri> m_FlowTable;
        std::vector<attr_UniAttri> attr_l;
    public:
        void haddle_packet(pcpp::Packet packet)
        {
            // 根据一个包的五元组计算 会话ID
            uint32_t hashVal = pcpp::hash5Tuple(&packet);

            // 如果是新会话
            if (m_FlowTable.find(hashVal) == m_FlowTable.end())
            {   
                // 清空表
                m_FlowTable[hashVal].clear();
            }

            // 如果是TCP包
            if (packet->isPacketOfType(pcpp::TCP))
            {
                pcpp::tcphdr* tcpHeader = packet.getLayerOfType(pcpp::TcpLayer)->getTcpHeader();
                m_FlowTable[hashVal].flag_tcp_seq.assign(tcpHeader->finFlag,
                                                        tcpHeader->synFlag,
                                                        tcpHeader->rstFlag,
                                                        tcpHeader->pshFlag,
                                                        tcpHeader->ackFlag,
                                                        tcpHeader->urgFlag,
                                                        tcpHeader->eceFlag,
                                                        tcpHeader->cwrFlag);
                                                        // 另一种可能是加入所有头作为表征
                
            }// 如果是UDP包
            else if(packet->isPacketOfType(pcpp::UDP))
            {
                pcpp::udphdr* udpHeader = packet.getLayerOfType(pcpp::TcpLayer)->getUdpHeader();
                m_FlowTable[hashVal].flag_udp_seq.assign(udpHeader->portSrc,
                                                        udpHeader->portDst,
                                                        udpHeader->length);
            }
            else{
                std::cout<<"found neither udp nor tcp packet,icmp maybe."<<std::endl;
            }

            int packet_length = packet.getRawPacket()->getRawDataLen();// 获取包长度


            m_FlowTable[hashVal].len_seq.push_back(packet_length);

            size_t  load_size= packet.getLayerOfType(pcpp::IP)->getLayerPayloadSize();        //负载长度   
            m_FlowTable[hashVal].len_load_seq.push_back(load_size);

        }
        void get_repr(){
            /*  get_repr：将map转换为list */
            for (const auto& pair : m_FlowTable) {
                pair.second.fullfil();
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
                    // 写vector
                    for (const auto& len : item.len_seq) {
                        outputFile << len << ',';
                    }
                    outputFile << '\n';
                }

            // 关闭文件
            outputFile.close();
            }

        }
};
    

