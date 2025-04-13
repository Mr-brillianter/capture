#include <iostream>
#include <vector>
#include <thread>
#include <atomic>
#include "PcapLiveDeviceList.h"
#include "SystemUtils.h"

#include <pcap.h>
#include <chrono>//获取日期
#include <mutex>

#include <iostream>
#include <fstream>
#include <string>

#include <iomanip>//格式化当前日期
#include <sstream> 
#include <unordered_map>
#include <set>
#include <unordered_set>

enum IpValue {
    EXTRAHIGH,
    HIGH,
    MEDIUM,
    LOW,
    EXTRALOW
};
// 将枚举值转换为字符串
std::string ipValueToString(IpValue value) {
    switch (value) {
        case IpValue::EXTRALOW: return "很低";
        case IpValue::LOW: return "较低";
        case IpValue::MEDIUM: return "中等";
        case IpValue::HIGH: return "较高";
        case IpValue::EXTRAHIGH: return "很高";
        default: return "未知";
    }
}

/* 用来计算一个ip地址的价值度元组
 */
struct IpValueTuple
{
    double ipValueScore;
    IpValue ipValue; // ip地址价值度

    double GB; // 数据量
    int64_t packet_count; //包数

    std::set<uint32_t> session_ids; // 会话id集合
    int64_t session_count; //通联会话数

};


/**
 * A struct for collecting packet statistics
 */
struct PacketStats
{ 
    int ipv4PacketCount = 0;
    int ipv6PacketCount = 0;
    uint64_t tcpPacketCount = 0;
    int udpPacketCount = 0;
    int dnsPacketCount = 0;
    int httpPacketCount = 0;
    int sslPacketCount = 0;
    uint64_t unknownTcpPacketCount = 0;

    long long totalBits = 0; // 总比特数
    long long totalPacketCounts = 0; // 总包数
    long long totalSessionCount = 0; // 总会话数
    double totalTime = 0.0; // 总传输时间（秒）
    double averageRate = 0.0;//平均速率
    std::chrono::time_point<std::chrono::system_clock> lastPacketTime; // 上一个数据包的时间
    bool firstPacket = true; // 标记是否为第一个数据包
    std::array<long long, 24 * 12> packetSize5minute = {0};    // 数据量（字节）
    std::array<long long, 24 * 12> averageRate5minute = {0};   // 平均速率（字节/秒）
    std::array<long long, 24 * 12> requestCount5minute = {0};  // 请求数量（基于流的统计）
    std::array<long long, 24 * 12> periodStartTimestamp = {0}; // 每个时间段的起始时间戳
    
    std::array<std::unordered_set<uint32_t>, 24 * 12> activeFlows;// 用于记录当前时间段的活跃流（五元组哈希值）
    std::vector<int64_t> packetCount5minute; // 每五分钟的包计数
    std::vector<int64_t> packetCounts; // 每两个小时的包计数
    std::vector<int64_t>packetCountsBits; // 每两个小时的包比特数
    std::unordered_map<std::string, IpValueTuple> Ip2IpValueTuple; // IP地址和价值度元组的映射

    std::mutex mutex; // 保护共享资源的互斥锁
    PacketStats() : packetCount5minute(24*12,0),packetCounts(12, 0),packetCountsBits(12,0),lastPacketTime(std::chrono::system_clock::now()) {} // 初始化

    // Constructor is optional here since the members are already initialized
    //PacketStats() = default;// 或者省略这一行，编译器会自动生成

    /**
     * Collect stats from a packet
     */

     // 已知TCP端口白名单
    const std::unordered_set<uint16_t> KNOWN_TCP_PORTS = {
        80,    // HTTP
        443,   // HTTPS
        22,    // SSH
        25,    // SMTP
        53,    // DNS-over-TCP
        21,    // FTP
        3389,  // RDP
        3306   // MySQL
    };
    void consumePacketProtocol(pcpp::Packet& packet)
    {        
        if (packet.isPacketOfType(pcpp::IPv4))
            ipv4PacketCount++;
        if (packet.isPacketOfType(pcpp::IPv6))
            ipv6PacketCount++;
         // 处理TCP协议
        if (packet.isPacketOfType(pcpp::TCP)) {
            tcpPacketCount++;

            bool isKnown = false;
            
            // 检测应用层协议（HTTP/SSL等）
            if (packet.isPacketOfType(pcpp::HTTP) || 
                packet.isPacketOfType(pcpp::SSL)  || 
                packet.isPacketOfType(pcpp::FTP)) { // 可根据需要扩展
                isKnown = true;
            }

            // 若应用层未知，检查端口白名单
            if (!isKnown) {
                pcpp::TcpLayer* tcpLayer = packet.getLayerOfType<pcpp::TcpLayer>();
                if (tcpLayer != nullptr) {
                    uint16_t destPort = ntohs(tcpLayer->getTcpHeader()->portDst);
                    isKnown = KNOWN_TCP_PORTS.find(destPort) != KNOWN_TCP_PORTS.end();
                }
            }

            // 双重判断均为未知则计数
            if (!isKnown) {
                unknownTcpPacketCount++;
            }
        }
        if (packet.isPacketOfType(pcpp::UDP))
            udpPacketCount++;
        if (packet.isPacketOfType(pcpp::DNS))
            dnsPacketCount++;
        if (packet.isPacketOfType(pcpp::HTTP))
            httpPacketCount++;
        if (packet.isPacketOfType(pcpp::SSL))
            sslPacketCount++;
    }
    // 更新每个IP的价值度
    void updateIpValueTuple(pcpp::Packet& packet)
    {

        std::string srcIp = packet.getLayerOfType<pcpp::IPv4Layer>()->getSrcIPAddress().toString();
        std::string dstIp = packet.getLayerOfType<pcpp::IPv4Layer>()->getDstIPAddress().toString();

        std::lock_guard<std::mutex> guard(mutex);

        Ip2IpValueTuple[srcIp].GB += packet.getRawPacket()->getRawDataLen() / 1024.0 / 1024.0 / 1024.0;
        Ip2IpValueTuple[dstIp].GB += packet.getRawPacket()->getRawDataLen() / 1024.0 / 1024.0 / 1024.0;
        Ip2IpValueTuple[srcIp].packet_count++;
        Ip2IpValueTuple[dstIp].packet_count++;
        uint32_t flowId = pcpp::hash5Tuple(&packet);
        Ip2IpValueTuple[srcIp].session_ids.insert(flowId);
        Ip2IpValueTuple[dstIp].session_ids.insert(flowId);
        Ip2IpValueTuple[srcIp].session_count = Ip2IpValueTuple[srcIp].session_ids.size();
        Ip2IpValueTuple[dstIp].session_count = Ip2IpValueTuple[dstIp].session_ids.size();
        // 计算价值度
        long long SessionCount =0;
        for (auto& item : Ip2IpValueTuple) {
            SessionCount += item.second.session_count;
        }
        // totalSessionCount = (SessionCount==0)?1:(SessionCount/2);
        totalSessionCount = SessionCount/2;
        // std::cout<<"Ip2IpValueTuple[srcIp].session_count"<<Ip2IpValueTuple[srcIp].session_count<<std::endl;
        // std::cout<<"Ip2IpValueTuple[dstIp].GB"<<Ip2IpValueTuple[dstIp].GB<<std::endl;
        // std::cout<<"Ip2IpValueTuple[dstIp].packet_count"<<Ip2IpValueTuple[dstIp].packet_count<<std::endl;
        // std::cout<<"totalSessionCount"<<totalSessionCount<<std::endl;
        // std::cout<<"totalPacketCounts"<<totalPacketCounts<<std::endl;
        // std::cout<<"totalBits"<<totalBits<<std::endl;
        Ip2IpValueTuple[srcIp].ipValueScore = (Ip2IpValueTuple[srcIp].session_count/totalSessionCount + 
                                                Ip2IpValueTuple[srcIp].GB/(totalBits/8000000000.0) +
                                                Ip2IpValueTuple[srcIp].packet_count/totalPacketCounts)/3;

        Ip2IpValueTuple[dstIp].ipValueScore = (Ip2IpValueTuple[dstIp].session_count/totalSessionCount + 
                                                Ip2IpValueTuple[dstIp].GB/(totalBits/8000000000.0)+
                                                Ip2IpValueTuple[dstIp].packet_count/totalPacketCounts)/3;
    }
    void out_value_file()
    {   
        std::vector<std::pair<std::string, double>> Ip_IpValueScores;
        
        for(auto& item:Ip2IpValueTuple){
            Ip_IpValueScores.push_back(std::make_pair(item.first,item.second.ipValueScore));
        }

        std::sort(Ip_IpValueScores.begin(),Ip_IpValueScores.end(),
        [](const std::pair<std::string, double>& a,const std::pair<std::string, double>& b){
            return a.second > b.second;
        });

        // 分配IP价值度
        for(auto& item:Ip2IpValueTuple){
            // 找到对应IP的排名
            auto it = std::find_if(Ip_IpValueScores.begin(), Ip_IpValueScores.end(),
                 [item](const std::pair<std::string, double>& a) {
                    return a.first == item.first;
                });
            int index= std::distance(Ip_IpValueScores.begin(), it);

            // 排名越靠前，价值越高
            if (index<= 5)
            {
                item.second.ipValue = IpValue::EXTRAHIGH;
            }
            else if (index> 5 && index<= 10)
            {
                item.second.ipValue = IpValue::HIGH;
            }
            else if (index> 10 && index<= 20)
            {
                item.second.ipValue = IpValue::MEDIUM;
            }
            else if (index> 20 && index<= 50)
            {
                item.second.ipValue = IpValue::LOW;
            }
            else
            {
                item.second.ipValue = IpValue::EXTRALOW;
            }
        }

        // 输出到价值度文件
        std::ofstream out_value("assets/ipValue.csv",std::ios::trunc);
        
        if (!out_value.is_open())
        {
            std::cout << "open file: assets/ipValue.csv failed"<< std::endl;
            throw (1);
        }
        
        out_value << "ip,packet_count,session_count,GBs,ipValue" << std::endl;
        
        for(int i = 0; i < std::min(20,static_cast<int>(Ip_IpValueScores.size())); i++)
        {
            // std::cout<<Ip_IpValueScores.size()<<std::endl;
            std::string ip = Ip_IpValueScores[i].first; 
            out_value<<ip<<","<<Ip2IpValueTuple[ip].packet_count<<","<<Ip2IpValueTuple[ip].session_count<<","<<Ip2IpValueTuple[ip].GB<<","<<ipValueToString(Ip2IpValueTuple[ip].ipValue)<<std::endl;
        }

        out_value.close();
    }
    /**
     * Print stats to console
     */
    void printProtocol(std::ostream& out)
    {
        out << "DateTime,IPv4 packet count,IPv6 packet count,TCP packet count,unknown TCP packet count,UDP packet count,DNS packet count,HTTP packet count,SSL packet count";
        for (size_t i = 0; i < packetCounts.size(); ++i)
        {
            out<<",Interval " << i * 2 << " - " << (i * 2 + 2) << " hours";
        }
        auto now = std::chrono::system_clock::now();

        // 转换为 time_t
        std::time_t now_time_t = std::chrono::system_clock::to_time_t(now);

        // 转换为 UTC 时间
        std::tm* utc_time = std::gmtime(&now_time_t); // 获取 UTC 时间

        // 手动调整为东八区 (UTC+8)
        utc_time->tm_hour += 8;

        // 修正时间溢出（例如加 8 小时超过一天）
        std::mktime(utc_time); // 自动调整溢出部分，比如日期、月份
        char buffer[100];
        std::strftime(buffer, sizeof(buffer), "%Y-%m-%d %H:%M:%S", utc_time);
        out   << std::endl
                    <<buffer<<","
                    <<ipv4PacketCount<< ","
                    <<ipv6PacketCount<< ","
                    <<tcpPacketCount << ","
                    <<unknownTcpPacketCount << ","
                    <<udpPacketCount << ","
                    <<dnsPacketCount << ","
                    <<httpPacketCount<< ","
                    <<sslPacketCount ;
        for (size_t i = 0; i < packetCounts.size(); ++i)
        {
            out<< ","<<packetCounts[i]/1000/1000 ;//m
        }
        out << std::endl;
    }

    void printProtocol_size(std::ostream& out)
    {
        out << "DateTime";
        for (size_t i = 0; i < packetCountsBits.size(); ++i)
        {
            out<<",Interval " << i * 2 << " - " << (i * 2 + 2) << " hours packet size";
        }
        auto now = std::chrono::system_clock::now();

        // 转换为 time_t
        std::time_t now_time_t = std::chrono::system_clock::to_time_t(now);

        // 转换为 UTC 时间
        std::tm* utc_time = std::gmtime(&now_time_t); // 获取 UTC 时间

        // 手动调整为东八区 (UTC+8)
        utc_time->tm_hour += 8;

        // 修正时间溢出（例如加 8 小时超过一天）
        std::mktime(utc_time); // 自动调整溢出部分，比如日期、月份
        char buffer[100];
        std::strftime(buffer, sizeof(buffer), "%Y-%m-%d %H:%M:%S", utc_time);
        out   << std::endl
                    <<buffer;
        for (size_t i = 0; i < packetCountsBits.size(); ++i)
        {
            out<< ","<<packetCountsBits[i]/1024/1024/1024 ;
        }
        out << std::endl;
    }

    /**
     * Clear all stats
     */
    void clear()
    {
        std::lock_guard<std::mutex> guard(mutex);
        std::fill(packetCounts.begin(), packetCounts.end(), 0);
        ipv4PacketCount = ipv6PacketCount = tcpPacketCount = unknownTcpPacketCount = dnsPacketCount = httpPacketCount = sslPacketCount = 0;
    }

    /**
     * Collect stats from a packet
     */
    void consumePacket5minute(pcpp::Packet& packet)
    {
        auto now = std::chrono::system_clock::now();
        // 将当前时间转换为当前时间戳（秒）
        auto seconds = std::chrono::duration_cast<std::chrono::seconds>(now.time_since_epoch()).count();

        // 加上28800秒（8小时）以转换为CST时间
        seconds += 28800; // CST = UTC + 8 hours
        int index = (seconds / 300) % (24*12); // 每五分钟一个时间段
        // 获取当前时间段起始的时间戳
        int currentPeriodStart = (seconds / 300) * 300;
        std::lock_guard<std::mutex> guard(mutex);
        
        packetCount5minute[index]++;
        // 获取当前数据包的大小
        int packetSize = packet.getRawPacket()->getRawDataLen();
        // 累计数据包大小
        packetSize5minute[index] += packetSize;
        // 计算平均速率（字节/秒）
        int elapsedSeconds = seconds - periodStartTimestamp[index];
        if (elapsedSeconds > 0)
        {
            averageRate5minute[index] = packetSize5minute[index] / elapsedSeconds;
        }
        else
        {
            averageRate5minute[index] = 0; // 无法计算速率时设置为 0
        }
        //计算哈希统计请求数
        // 如果时间段更新，则清理过期的流记录
        if (periodStartTimestamp[index] != currentPeriodStart)
        {
            periodStartTimestamp[index] = currentPeriodStart;
            activeFlows[index].clear(); // 清理上一个时间段的流记录
            requestCount5minute[index] = 0; // 重置请求数量
            averageRate5minute[index] = 0;  // 重置平均速率
        }

        // 使用 PcapPlusPlus 提供的 hash5Tuple 计算五元组的哈希值
        uint32_t flowId = pcpp::hash5Tuple(&packet);

        // 统计请求数量（基于流）
        if (activeFlows[index].find(flowId) == activeFlows[index].end())
        {
            // 如果当前流的哈希值不存在，则新增记录并增加请求计数
            activeFlows[index].insert(flowId);
            requestCount5minute[index]++;
        }

    }
    
    // 将时间戳转换为格式化字符串（例如：2024-12-24 14:30:00）
    std::string formatTimestamp(int timestamp)
    {
        std::time_t t = timestamp;
        std::tm* tm = std::gmtime(&t); // 转为 UTC 时间
        std::stringstream ss;
        ss << std::put_time(tm, "%Y-%m-%d %H:%M:%S");
        return ss.str();
    }

    // 输出统计数据到 CSV 文件（默认输出到 trafficDetails.csv）
    void outputToCSV(const std::string& filename = "./assets/trafficDetails.csv")
    {
        std::lock_guard<std::mutex> guard(mutex);

        std::ofstream out(filename, std::ios::app);
        if (!out.is_open())
        {
            throw std::runtime_error("Unable to open file: " + filename);
        }

        // 如果文件是新创建的，写入表头（检查文件是否为空）
        if (out.tellp() == 0) // 判断文件是否为空
        {
            out << "Time Period,Data Size,Packet Count,Request Count,Average Rate\n";
        }

        // 遍历每个时间段并写入数据
        for (int i = 0; i < 24 * 12; i++)
        {
            // 如果时间段没有数据，跳过
            if (periodStartTimestamp[i] == 0)
                continue;

            // 格式化时间段
            std::string timePeriod = formatTimestamp(periodStartTimestamp[i]);

            // 格式化数据大小和速率
            std::string dataSize = std::to_string(packetSize5minute[i]/1024) + "KB";
            std::string avgRate = std::to_string(averageRate5minute[i]/1024) + "KB/s";

            // 写入一行数据
            out << timePeriod << ","
                 << dataSize << ","
                 << packetCount5minute[i] << ","
                 << requestCount5minute[i] << ","
                 << avgRate << "\n";
        }

        out.close();
    }

    void consumePacket(pcpp::Packet& packet)
    {
        auto now = std::chrono::system_clock::now();
        // 将当前时间转换为当前时间戳（秒）
        auto seconds = std::chrono::duration_cast<std::chrono::seconds>(now.time_since_epoch()).count();

        // 加上28800秒（8小时）以转换为CST时间
        seconds += 28800; // CST = UTC + 8 hours
        int index = (seconds / 3600) % 24 / 2; // 每两个小时一个时间段
        
        {
            std::lock_guard<std::mutex> guard(mutex);
            packetCounts[index]++;
            totalPacketCounts++;
            // 获取数据包的字节大小
            size_t packetSizeBytes = packet.getRawPacket()->getRawDataLen();
            //std::cout << packetSizeBytes << std::endl;
            packetCountsBits[index] += packetSizeBytes*8;
            // 更新总比特数
            totalBits += packetSizeBytes*8; // 转换为bit
        }

         // 计算时间差并更新总时间
        if (firstPacket) 
        {
            firstPacket = false; // 第一个数据包处理,在处理第一个数据包时不更新 totalTime，确保只有在有数据包被处理后才计算速率。
            lastPacketTime = now; // 记录第一个数据包时间
        } 
        else 
        {
            double timeDiff = std::chrono::duration<double>(now - lastPacketTime).count(); // 计算时间差（秒）
            totalTime += timeDiff;
        }
        lastPacketTime = now; // 更新最后一个数据包时间
        
        // 更新平均速率
        if (totalTime > 0) 
        {
            averageRate = totalBits / totalTime; // 比特每秒
        }
    }

    /**
     * Print stats to console
     */
    void printToConsole()
    {
        // std::lock_guard<std::mutex> guard(mutex);
        // std::cout << "Packet counts for the last 24 hours (2-hour intervals):" << std::endl;
        // for (size_t i = 0; i < packetCounts.size(); ++i)
        // {
            // std::cout << "Interval " << i * 2 << " - " << (i * 2 + 2) << " hours: " << packetCounts[i] << " packets" << std::endl;
        // }
         
    }

    // 获取当前日期字符串并且输出传输速率
    std::string getCurrentDate()
    {
        auto now = std::chrono::system_clock::now();
        auto time_t_now = std::chrono::system_clock::to_time_t(now);
        std::tm local_tm = *std::localtime(&time_t_now);
        
        // 格式化日期字符串
        std::ostringstream dateStream;
        dateStream << std::put_time(&local_tm, "%Y-%m-%d %H:%M:%S"); // 格式化为 "YYYY-MM-DD HH:MM:SS"

        // 输出平均传输速率
        
        if (totalTime > 0)
        {
            averageRate = totalBits / totalTime; // 比特每秒
            std::cout << "totalBits: " << totalBits/1024/1024 << "mb" << std::endl;
            std::cout << "totalTime: " << totalTime << "second" << std::endl;
            std::cout << "Average transmission rate: " << averageRate/1024/1024 << " mb/second" << std::endl;
        }
        else 
        {
            std::cout << "No data processed yet." << std::endl;
        }
        return dateStream.str();
    }
    //定义文本输出存储历史记录
    void out_file()
    {

        //std::ofstream out("history.txt", std::ios::trunc); // 清空文件
        std::ofstream out("assets/data/time_stats.csv",std::ios::app);//输出附加在文件末尾        
        if (out.is_open())
        {
            // 加锁以确保线程安全
            std::lock_guard<std::mutex> guard(mutex);

            // std::string currentDate --user-data-dir= getCurrentDate(); // 获取当前日期
            // out << "[" << currentDat--user-data-dire << "]"<< "result is:" <<std::endl;
            printProtocol(out); // 将输--user-data-dir出发送到文件
            
            // 打印各类协议数量到控制台--user-data-dir
            // printProtocol(std::cout)--user-data-dir;
            
            // for (size_t i = 0; i < packetCounts.size(); ++i)
            // {
            //     //输出到控制台
            //     // std::cout << "Interval " << i * 2 << " - " << (i * 2 + 2) << " hours: " << packetCounts[i] << " packets" << std::endl;

            //     //输出到文件                
            //     out << "Interval " << i * 2 << " - " << (i * 2 + 2) << " hours: " << packetCounts[i] << " packets" << std::endl;
            // }
            // out << "totalBits: " << totalBits/1024/1024 << "mb" << std::endl;
            // out << "totalTime: " << totalTime << "second" << std::endl;
            // out << "Average transmission rate: " << averageRate/1024/1024 << " mb/second" << std::endl;
            // out << std::endl;
           
            out.close();
        }
        else
        {
            std::cerr << "无法打开文件:assets/data/time_stats.csv" <<std::endl;
        }
    }
    void out_file_size()
    {
        //std::ofstream out("history.txt", std::ios::trunc); // 清空文件
        std::ofstream out("assets/data/time_stats_size.csv",std::ios::app);//输出附加在文件末尾        
        if (out.is_open())
        {
            // 加锁以确保线程安全
            std::lock_guard<std::mutex> guard(mutex);
            printProtocol_size(out); // 将输出发送到文件
            
            out.close();
        }
        else
        {
            std::cerr << "无法打开文件" <<std::endl;
        }
    }
};

/**
 * A callback function for the async capture which is called each time a packet is captured
 */
// static void onPacketArrives(pcpp::RawPacket* packet, pcpp::PcapLiveDevice* dev, void* cookie)
// {
//     // extract the stats object from the cookie
//     auto* stats = static_cast<PacketStats*>(cookie);

//     // parse the raw packet
//     pcpp::Packet parsedPacket(packet);

//     // collect stats from packet
//     stats->consumePacket(parsedPacket);
//     stats->consumePacketProtocol(parsedPacket);
//     stats ->updateIpValueTuple(parsedPacket);
// }
