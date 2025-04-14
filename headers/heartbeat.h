// #include <iostream>
// #include <fstream>
// #include <chrono>
// #include <ctime>
// #include <iomanip>
// #include <mutex>
// #include <vector>
// #include <pcap.h>
// #include <netinet/if_ether.h>
// #include <netinet/ip.h>
// #include <netinet/tcp.h>

// // 定义24小时的时间段
// const char *timeIntervals[] = {
//     "00:00 - 02:00", "02:00 - 04:00", "04:00 - 06:00", "06:00 - 08:00",
//     "08:00 - 10:00", "10:00 - 12:00", "12:00 - 14:00", "14:00 - 16:00",
//     "16:00 - 18:00", "18:00 - 20:00", "20:00 - 22:00", "22:00 - 24:00"
// };
// std::atomic<bool> is_stop{false};
// // 全局变量，记录上次写入文件的时间
// std::chrono::system_clock::time_point lastWriteTime = std::chrono::system_clock::now();
// // 用于存储每个时间段的心跳包数量
// std::vector<int> tcpHeartbeatCounts(12, 0);

// // 线程安全的输出 CSV 文件的互斥量
// std::mutex mutex;


// void printheartbeat(std::ostream& out, const std::vector<int>& tcpHeartbeatCounts)
// {
//     out << "DateTime";
//     for (size_t i = 0; i < tcpHeartbeatCounts.size(); ++i)
//     {
//         out << ",Interval " << i * 2 << " - " << (i * 2 + 2) << " hours";
//     }
//     out << std::endl;

//     auto now = std::chrono::system_clock::now();

//     // 转换为 time_t
//     std::time_t now_time_t = std::chrono::system_clock::to_time_t(now);

//     // 转换为 UTC 时间
//     std::tm* utc_time = std::gmtime(&now_time_t); // 获取 UTC 时间
//     if (utc_time == nullptr)
//     {
//         std::cerr << "Error: failed to convert time to UTC." << std::endl;
//         return; // 或者退出处理逻辑
//     }

//     // 手动调整为东八区 (UTC+8)
//     utc_time->tm_hour += 8;

//     // 修正时间溢出（例如加 8 小时超过一天）
//     std::mktime(utc_time); // 自动调整溢出部分，比如日期、月份

//     char buffer[100];
//     if (std::strftime(buffer, sizeof(buffer), "%Y-%m-%d %H:%M:%S", utc_time) == 0)
//     {
//         std::cerr << "Error: failed to format time." << std::endl;
//         return; // 如果时间格式化失败，直接返回
//     }
//     out << buffer;

//     for (size_t i = 0; i < tcpHeartbeatCounts.size(); ++i)
//     {
//         out << "," << tcpHeartbeatCounts[i];
//     }
//     out << std::endl;
// }

// void out_file(const std::vector<int>& tcpHeartbeatCounts)
// {
//     std::ofstream out("assets/data/heartbeat.csv", std::ios::app); // 输出附加在文件末尾
//     if (!out.is_open())
//     {
//         std::cerr << "无法打开文件:assets/data/heartbeat.csv" << std::endl;
//         return; // 如果文件无法打开，直接返回
//     }
//     {
//         // 加锁以确保线程安全
//         std::lock_guard<std::mutex> guard(mutex);
//         // 使用缓冲区优化写入性能
//         std::stringstream buffer;
//         printheartbeat(buffer, tcpHeartbeatCounts);
//         out << buffer.rdbuf();
        
//     }
// }

// // 处理捕获到的数据包的子函数
// void packets_handler(u_char *args, const struct pcap_pkthdr *header, const u_char *packet)
// {
//     struct ether_header *eth_header = (struct ether_header *)packet;
//     const struct ip *ip_header = (const struct ip *)(packet + sizeof(struct ether_header));
//     int ip_protocol = ip_header->ip_p;

//     if (ip_protocol == IPPROTO_TCP)
//     {
//         const struct tcphdr *tcp_header = (const struct tcphdr *)(packet + sizeof(struct ether_header) + sizeof(struct ip));

//         // 检查是否为心跳包
//         if (tcp_header->th_flags == TH_ACK)
//         {
            
//             auto now = std::chrono::system_clock::now();
//         // 将当前时间转换为当前时间戳（秒）
//         auto seconds = std::chrono::duration_cast<std::chrono::seconds>(now.time_since_epoch()).count();

//         // 加上28800秒（8小时）以转换为CST时间
//         seconds += 28800; // CST = UTC + 8 hours
//         int timeIndex = (seconds / 3600) % 24 / 2; // 每两个小时一个时间段
        
//         {
//             std::lock_guard<std::mutex> guard(mutex);
//             tcpHeartbeatCounts[timeIndex]++;
//         }    
//             // 检查是否距离上次写入已经超过 30 秒
//             if (std::chrono::duration_cast<std::chrono::seconds>(now - lastWriteTime).count() >= 30)
//             {
//                 printf("%s: %d 个心跳包\n", timeIntervals[timeIndex], tcpHeartbeatCounts[timeIndex]);
//                 out_file(tcpHeartbeatCounts);
//                 lastWriteTime = now; // 更新上次写入时间
//             }
//         }
//     }
// }

// // 子函数,用于初始化并启动心跳包捕获
// void startHeartbeatCapture(const char *device)
// {
//     char errbuf[PCAP_ERRBUF_SIZE];
//     pcap_t *handle;

//     // 打开网络接口
//     handle = pcap_open_live(device, BUFSIZ, 1, 1000, errbuf);
//     if (handle == nullptr)
//     {
//         fprintf(stderr, "Couldn't open device %s: %s\n", device, errbuf);
//         return;
//     }

//     // 设置过滤规则,仅捕获 TCP 数据包
//     struct bpf_program filter;
//     pcap_compile(handle, &filter, "tcp", 0, 0);
//     pcap_setfilter(handle, &filter);

//     // 开始捕获数据包
//     while (!is_stop)
//     {
//         pcap_dispatch(handle, 10, packets_handler, NULL); // 每次处理 10 个数据包
//         std::this_thread::sleep_for(std::chrono::milliseconds(100)); // 防止 CPU 占用过高
//     }

//     // 释放资源
//     pcap_freecode(&filter);
//     pcap_close(handle);

// }

// // int main()
// // {
// //     startHeartbeatCapture("en0"); // 根据您的实际网络设备名称进行修改
// //     return 0;
// // }

#include <iostream>
#include <fstream>
#include <chrono>
#include <ctime>
#include <iomanip>
#include <mutex>
#include <vector>
#include <queue>
#include <atomic>
#include <pcap.h>
#include <netinet/if_ether.h>
#include <netinet/ip.h>
#include <netinet/tcp.h>

// 定义24小时的时间段
const char *timeIntervals[] = {
    "00:00 - 02:00", "02:00 - 04:00", "04:00 - 06:00", "06:00 - 08:00",
    "08:00 - 10:00", "10:00 - 12:00", "12:00 - 14:00", "14:00 - 16:00",
    "16:00 - 18:00", "18:00 - 20:00", "20:00 - 22:00", "22:00 - 24:00"
};
std::atomic<bool> is_stop{false};

// 全局变量，记录上次写入文件的时间
std::chrono::system_clock::time_point lastWriteTime = std::chrono::system_clock::now();

// 用于存储每个时间段的异常心跳包数量
std::vector<int> tcpHeartbeatCounts(12, 0);

// 线程安全的互斥量
std::mutex mutex;

// 时间窗口结构（用于异常检测）
struct PacketRecord {
    std::chrono::system_clock::time_point timestamp;
    size_t size;
};
std::queue<PacketRecord> packetWindow;  // 滑动窗口队列（最近1秒）
std::mutex windowMutex;  // 窗口队列专用锁

// 输出 CSV 文件
void printheartbeat(std::ostream& out, const std::vector<int>& tcpHeartbeatCounts) {
    out << "DateTime";
    for (size_t i = 0; i < tcpHeartbeatCounts.size(); ++i) {
        out << ",Interval " << i * 2 << " - " << (i * 2 + 2) << " hours";
    }
    out << std::endl;

    auto now = std::chrono::system_clock::now();
    std::time_t now_time_t = std::chrono::system_clock::to_time_t(now);
    std::tm* utc_time = std::gmtime(&now_time_t);
    utc_time->tm_hour += 8;  // 调整为东八区
    std::mktime(utc_time);

    char buffer[100];
    std::strftime(buffer, sizeof(buffer), "%Y-%m-%d %H:%M:%S", utc_time);
    out << buffer;

    for (size_t i = 0; i < tcpHeartbeatCounts.size(); ++i) {
        out << "," << tcpHeartbeatCounts[i];
    }
    out << std::endl;
}

void out_file(const std::vector<int>& tcpHeartbeatCounts) {
    std::ofstream out("assets/data/heartbeat.csv", std::ios::app);
    if (!out.is_open()) {
        std::cerr << "无法打开文件: assets/data/heartbeat.csv" << std::endl;
        return;
    }
    {
        std::lock_guard<std::mutex> guard(mutex);
        std::stringstream buffer;
        printheartbeat(buffer, tcpHeartbeatCounts);
        out << buffer.rdbuf();
    }
}

// 处理数据包
void packets_handler(u_char *args, const struct pcap_pkthdr *header, const u_char *packet) {
    const size_t packet_size = header->len;  // 单位：字节
    struct ether_header *eth_header = (struct ether_header *)packet;
    const struct ip *ip_header = (const struct ip *)(packet + sizeof(struct ether_header));
    int ip_protocol = ip_header->ip_p;

    if (ip_protocol == IPPROTO_TCP) {
        const struct tcphdr *tcp_header = (const struct tcphdr *)(packet + sizeof(struct ether_header) + sizeof(struct ip));

        if (tcp_header->th_flags == TH_ACK) {
            auto now = std::chrono::system_clock::now();
            auto seconds = std::chrono::duration_cast<std::chrono::seconds>(now.time_since_epoch()).count() + 28800;
            int timeIndex = (seconds / 3600) % 24 / 2;

            // --- 异常检测逻辑 ---
            bool is_abnormal = false;
            {
                std::lock_guard<std::mutex> guard(windowMutex);
                // 清理过期记录（超过1秒）
                while (!packetWindow.empty() && 
                       std::chrono::duration_cast<std::chrono::seconds>(now - packetWindow.front().timestamp).count() >= 1) {
                    packetWindow.pop();
                }
                // 判断异常条件（包大小 > 128KB 或 窗口包数 > 50）
                is_abnormal = (packet_size > 128 * 1024) || (packetWindow.size() >= 100);
                // 记录当前包
                packetWindow.push({now, packet_size});
            }

            // --- 更新统计 ---
            if (is_abnormal) {
                std::lock_guard<std::mutex> guard(mutex);
                tcpHeartbeatCounts[timeIndex]++;
            }

            // --- 定期写入文件 ---
            if (std::chrono::duration_cast<std::chrono::seconds>(now - lastWriteTime).count() >= 30) {
                printf("[%s] 异常心跳包数: %d\n", timeIntervals[timeIndex], tcpHeartbeatCounts[timeIndex]);
                out_file(tcpHeartbeatCounts);
                lastWriteTime = now;
            }
        }
    }
}

// 启动抓包
void startHeartbeatCapture(const char *device) {
    char errbuf[PCAP_ERRBUF_SIZE];
    pcap_t *handle = pcap_open_live(device, BUFSIZ, 1, 1000, errbuf);
    if (!handle) {
        fprintf(stderr, "无法打开设备 %s: %s\n", device, errbuf);
        return;
    }

    struct bpf_program filter;
    pcap_compile(handle, &filter, "tcp", 0, 0);
    pcap_setfilter(handle, &filter);

    while (!is_stop) {
        pcap_dispatch(handle, 10, packets_handler, NULL);
        std::this_thread::sleep_for(std::chrono::milliseconds(100));
    }

    pcap_freecode(&filter);
    pcap_close(handle);
}