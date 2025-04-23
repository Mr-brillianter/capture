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

static const size_t MAX_HEARTBEAT_LINES = 1000;

// 限制CSV文件最大行数：保留表头与最新 max_lines 行
static void limit_csv_lines(const std::string& filename, size_t max_lines) {
    std::ifstream infile(filename);
    std::vector<std::string> lines;
    std::string line;
    while (std::getline(infile, line)) {
        lines.push_back(line);
    }
    infile.close();
    // 行数未超出，则直接返回
    if (lines.size() <= max_lines + 1) return; // +1 表头
    // 构建新内容
    std::vector<std::string> new_lines;
    new_lines.push_back(lines.front());
    new_lines.insert(new_lines.end(), lines.end() - max_lines, lines.end());
    std::ofstream outfile(filename, std::ios::trunc);
    for (auto &l : new_lines) outfile << l << "\n";
    outfile.close();
}

// 输出 CSV 文件
void printHeartbeat(const std::vector<int>& tcpHeartbeatCounts) {
    const std::string filename = "/home/njust/program/pcapplusplus-23.09-ubuntu-20.04-gcc-9.4.0-x86_64/backend-demo/stats/heartbeat.csv";
    bool needHeader = true;
    std::ifstream fin(filename);
    if (fin.is_open()) {
        std::string hdr;
        if (std::getline(fin, hdr))
        {
            if (hdr.rfind("DateTime", 0) == 0)
                needHeader = false;
        }
        fin.close();
    }
    std::ofstream out(filename, std::ios::app);
    if (!out.is_open()) { std::cerr << "无法打开文件: " << filename << std::endl; return; }
    std::lock_guard<std::mutex> guard(mutex);
    if (needHeader) {
        out << "DateTime";
        for (size_t i = 0; i < tcpHeartbeatCounts.size(); ++i)
            out << ",Interval " << i*2 << " - " << i*2+2 << " hours";
        out << std::endl;
    }

    // 输出数据行
    auto now = std::chrono::system_clock::now();
    std::time_t t = std::chrono::system_clock::to_time_t(now);
    std::tm* tm = std::gmtime(&t);
    tm->tm_hour += 8; std::mktime(tm);
    char buf[64]; std::strftime(buf, sizeof(buf), "%Y-%m-%d %H:%M:%S", tm);
    out << buf;
    for (auto cnt : tcpHeartbeatCounts) out << "," << cnt;
    out << std::endl;
    out.close();
    limit_csv_lines(filename, MAX_HEARTBEAT_LINES);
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
                is_abnormal = (packet_size > 128 * 1024) || (packetWindow.size() >= 50);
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
                printHeartbeat(tcpHeartbeatCounts);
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