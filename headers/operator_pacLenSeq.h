// TODO：移除不用的头
#include <vector>
#pragma once

#include <unordered_map>

#include <functional>
#include <sstream>
#include "HttpLayer.h"
#include "TcpLayer.h"
#include "IPv4Layer.h"
#include "PayloadLayer.h"
#include "PacketUtils.h"
#include "SystemUtils.h"


// 包长
typedef int packet_len;


// 提取出来的属性：全包长序列，为了以后添加更多属性写成结构体
struct attr_UniAttri
{
    std::vector<packet_len> pac_len_seq;
    
    void clear()
		{
			pac_len_seq.clear();
		}
};



class Operator_flow_len_seq
{   
    private:
        //给定ID，查找 
        std::unordered_map<uint32_t, attr_UniAttri> m_FlowTable;
        std::vector<attr_UniAttri> attr_l;
    public:
        void haddle_packet(pcpp::Packet packet)
        {
            // 根据一个包的五元组计算 流ID
            uint32_t hashVal = pcpp::hash5Tuple(&packet);

            // 获取包长度
            packet_len packet_length = packet.getRawPacket()->getRawDataLen();

            // 如果是新流
            if (m_FlowTable.find(hashVal) == m_FlowTable.end())
            {   
                // 添加空信息
                m_FlowTable[hashVal].clear();
                // 加入包长
                m_FlowTable[hashVal].pac_len_seq.push_back(packet_length);
            }
            else
            {
                m_FlowTable[hashVal].pac_len_seq.push_back(packet_length);
            }
        }
        void get_repr(){
            /*  get_repr：将map转换为包长序列的序列 */
            for (const auto& pair : m_FlowTable) {
                attr_l.push_back(pair.second);
            }
        }
        void to_csv(std::string filename = "output.csv")
        {   
            // 生成v_flow_len_seq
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
                    for (const auto& len : item.pac_len_seq) {
                        outputFile << len << ',';
                    }
                    outputFile << '\n';
                }

            // 关闭文件
            outputFile.close();
            }

        }
};
    

