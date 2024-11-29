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
/**
 * A struct for collecting packet statistics
 */
struct PacketStats
{ 
    int ipv4PacketCount = 0;
    int ipv6PacketCount = 0;
    int tcpPacketCount = 0;
    int udpPacketCount = 0;
    int dnsPacketCount = 0;
    int httpPacketCount = 0;
    int sslPacketCount = 0;

    long long totalBits = 0; // 总比特数
    double totalTime = 0.0; // 总传输时间（秒）
    double averageRate = 0.0;//平均速率
    std::chrono::time_point<std::chrono::system_clock> lastPacketTime; // 上一个数据包的时间
    bool firstPacket = true; // 标记是否为第一个数据包
    
    std::vector<int64_t> packetCounts; // 每两个小时的包计数
    std::vector<int64_t>packetCountsBits; // 每两个小时的包比特数
    std::mutex mutex; // 保护共享资源的互斥锁
    PacketStats() : packetCounts(12, 0),packetCountsBits(12,0),lastPacketTime(std::chrono::system_clock::now()) {} // 初始化

    // Constructor is optional here since the members are already initialized
    //PacketStats() = default;// 或者省略这一行，编译器会自动生成

    /**
     * Collect stats from a packet
     */
    void consumePacketProtocol(pcpp::Packet& packet)
    {        
        if (packet.isPacketOfType(pcpp::IPv4))
            ipv4PacketCount++;
        if (packet.isPacketOfType(pcpp::IPv6))
            ipv6PacketCount++;
        if (packet.isPacketOfType(pcpp::TCP))
            tcpPacketCount++;
        if (packet.isPacketOfType(pcpp::UDP))
            udpPacketCount++;
        if (packet.isPacketOfType(pcpp::DNS))
            dnsPacketCount++;
        if (packet.isPacketOfType(pcpp::HTTP))
            httpPacketCount++;
        if (packet.isPacketOfType(pcpp::SSL))
            sslPacketCount++;
    }

    /**
     * Print stats to console
     */
    void printProtocol(std::ostream& out)
    {
        out << "DateTime,IPv4 packet count,IPv6 packet count,TCP packet count,UDP packet count,DNS packet count,HTTP packet count,SSL packet count";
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
        ipv4PacketCount = ipv6PacketCount = tcpPacketCount = udpPacketCount = dnsPacketCount = httpPacketCount = sslPacketCount = 0;
    }

    /**
     * Collect stats from a packet
     */
    void consumePacket(pcpp::Packet& packet)
    {
        auto now = std::chrono::system_clock::now();
        // 将当前时间转换为当前时间戳（秒）
        auto seconds = std::chrono::duration_cast<std::chrono::seconds>(now.time_since_epoch()).count();

        // 加上28800秒（8小时）以转换为CST时间
        seconds += 28800; // CST = UTC + 8 hours
        int index = (seconds / 3600) % 24 / 2; // 每两个小时一个时间段
        
        std::lock_guard<std::mutex> guard(mutex);
        packetCounts[index]++;

         // 获取数据包的字节大小
        size_t packetSizeBytes = packet.getRawPacket()->getRawDataLen();
        //std::cout << packetSizeBytes << std::endl;
        packetCountsBits[index] += packetSizeBytes*8;
        // 更新总比特数
        totalBits += packetSizeBytes*8; // 转换为bit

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
        std::lock_guard<std::mutex> guard(mutex);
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
    void outfile()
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
            std::cerr << "无法打开文件" <<std::endl;
        }
    }
    void outfile_size()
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
static void onPacketArrives(pcpp::RawPacket* packet, pcpp::PcapLiveDevice* dev, void* cookie)
{
    // extract the stats object from the cookie
    auto* stats = static_cast<PacketStats*>(cookie);

    // parse the raw packet
    pcpp::Packet parsedPacket(packet);

    // collect stats from packet
    stats->consumePacket(parsedPacket);
    stats->consumePacketProtocol(parsedPacket);
}

/**
 * main method of the application
 */
/* int main(int argc, char* argv[])
{
    // IPv4 address of the interface we want to sniff
    std::string interfaceIPAddr = "192.168.31.101";

    // find the interface by IP address
    auto* dev = pcpp::PcapLiveDeviceList::getInstance().getPcapLiveDeviceByIp(interfaceIPAddr);
    if (dev == nullptr)
    {
        std::cerr << "Cannot find interface with IPv4 address of '" << interfaceIPAddr << "'" << std::endl;
        return 1;
    }

    // open the device before starting capturing packets
    if (!dev->open())
    {
        std::cerr << "Cannot open device" << std::endl;
        return 1;
    }

    // create the stats object
    PacketStats stats;

    // Async packet capture with a callback function
    std::cout << std::endl << "Starting async capture..." << std::endl;
    dev->startCapture(onPacketArrives, &stats);

    // Keep the capture running until the user decides to stop
    std::atomic<bool> running(true);
    std::thread statsPrinter([&]() {
        while (running)
        {
            std::this_thread::sleep_for(std::chrono::seconds(10)); // 每10秒打印一次统计信息
            // stats.printToConsole();

            //调用函数历史记录文件写入
            stats.outfile();
            stats.outfile_size();
        }
    });

    std::cout << "Press Enter to stop capturing..." << std::endl;
    std::cin.get(); // 等待用户输入

    // Stop capturing packets
    running = false;
    dev->stopCapture();
    statsPrinter.join(); // 等待统计打印线程结束

    // Print final results
    std::cout << "Final Results:" << std::endl;

  
    
    

    // Clear stats
    // stats.clear();   
    dev->close();

    return 0;
} */