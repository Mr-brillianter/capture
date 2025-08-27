/**
 * @file HashTableManager.h
 * @brief 网络流推理跟踪的哈希表管理器
 * @details 维护哪些流hash已经被推理，哪些应该被推理。此文件定义了用于管理网络流哈希值的类和结构，
 *          跟踪哪些流已经被处理用于推理，并维护准备进行机器学习推理的流队列。
 *          它通过套接字连接与Python推理客户端进行通信。
 * @author 网络流量分析团队
 * @date 2024
 * @version 1.0
 */

#include <iostream>
#include <unordered_map>
#include <vector>
#include <queue>
#include <chrono>
#include <sstream>
#include <headers/SocketServer.h>

/**
 * @def MAX_SEND_ONCE
 * @brief 一次向Python客户端发送的最大哈希值数量
 * @details 限制推理请求的批次大小，防止Python推理客户端过载，确保合理的响应时间
 */
#define MAX_SEND_ONCE 2000

/**
 * @enum LogLevel
 * @brief 日志级别枚举
 * @details 定义日志消息的严重程度级别，用于调试和监控系统行为
 */
enum class LogLevel {
    INFO,       /**< @brief 信息性消息 */
    WARNING,    /**< @brief 潜在问题的警告消息 */
    ERROR       /**< @brief 严重问题的错误消息 */
};

/**
 * @struct HashEntry
 * @brief 哈希表中条目的结构体
 * @details 每个条目跟踪流的包数以及是否已被处理用于推理。使用位字段优化内存使用。
 */
struct HashEntry {
    uint8_t packetCount : 7;    /**< @brief 流中的包数（最大127，足够记录到100的阈值） */
    bool isInferred : 1;        /**< @brief 标志位，指示流是否已被推理处理 */
    
    /**
     * @brief 默认构造函数
     * @details 初始化包数为0，推理标志为false
     */
    HashEntry() : packetCount(0), isInferred(false) {}
};

/**
 * @class HashTableManager
 * @brief 维护哈希表的类
 * @details 此类维护网络流的哈希表，跟踪包数，管理准备推理的流队列，
 *          并通过套接字连接与Python推理客户端通信。它运行后台服务器线程
 *          来处理客户端连接和定期数据传输。
 */
class HashTableManager {
private:
    static constexpr size_t MAX_HASH_TABLE_SIZE = 1000000;  /**< @brief 哈希表最大容量 */
    static constexpr int RECONNECT_DELAY_MS = 5000;         /**< @brief 重连延迟（毫秒） */
    static constexpr int PACKET_THRESHOLD = 100;            /**< @brief 包数阈值 */
    
    std::unordered_map<uint32_t, HashEntry> hashTable;      /**< @brief 存储哈希表数据 */
    std::queue<uint32_t> inferenceQueue;                    /**< @brief 待推理队列 */
    SocketServer server;                                     /**< @brief 用于Python客户端通信的套接字服务器 */
    std::thread server_thread;                              /**< @brief 服务器线程 */
    std::atomic<bool> running;                              /**< @brief 控制服务器线程运行 */
    std::mutex hashTable_mutex;                             /**< @brief 保护哈希表的互斥锁 */
    std::mutex queue_mutex;                                 /**< @brief 保护待推理队列的互斥锁 */

    /**
     * @brief 记录日志
     * @param level 日志消息的严重程度级别
     * @param message 要记录的消息内容
     * @details 格式化并输出带有时间戳和级别信息的日志消息
     */
    void log(LogLevel level, const std::string& message) {
        static const char* level_strings[] = {"INFO", "WARNING", "ERROR"};
        std::stringstream ss;
        auto now = std::chrono::system_clock::now();
        auto now_c = std::chrono::system_clock::to_time_t(now);
        ss << std::put_time(std::localtime(&now_c), "%Y-%m-%d %H:%M:%S")
           << " [" << level_strings[static_cast<int>(level)] << "] "
           << message << std::endl;
        std::cout << ss.str();
        std::cout.flush();
    }

    /**
     * @brief 服务器线程函数
     * @details 初始化套接字服务器，等待Python客户端连接，
     *          并定期向连接的客户端发送推理数据。处理连接失败并尝试重连。
     * @throws std::runtime_error 如果服务器初始化失败
     */
    void server_routine() {
        std::cerr << "server_routine线程启动" << std::endl;
        log(LogLevel::INFO, "开始初始化服务器...");
        
        // 初始化服务器
        if (!server.init()) {
            log(LogLevel::ERROR, "服务器初始化失败");
            throw std::runtime_error("服务器初始化失败");
        }

        // 等待客户端连接
        log(LogLevel::INFO, "等待Python客户端连接...");
        
        // 阻塞，等待连接
        server.accept_connection();
        log(LogLevel::INFO, "Python客户端连接成功");

        // 连接成功后，每12秒发送一次数据
        while (running) {
            try {
                talk_to_python();
                std::this_thread::sleep_for(std::chrono::seconds(12));
            } catch (const std::exception& e) {
                log(LogLevel::ERROR, std::string("与Python客户端通信异常: ") + e.what());
                break;  // 跳出内层循环，重新连接
            }
        }
        log(LogLevel::INFO, "客户端连接断开，等待重新连接...");
    }

public:
    /**
     * @brief 构造函数
     * @details 初始化哈希表管理器并启动后台服务器线程
     */
    HashTableManager() : running(true) {
        // 启动服务器线程
        server_thread = std::thread(&HashTableManager::server_routine, this);
    }

    /**
     * @brief 析构函数
     * @details 停止服务器线程并关闭 socket，使 accept 能被中断
     */
    ~HashTableManager() {
        // 停止服务器线程并关闭 socket，使 accept 能被中断
        running = false;
        if (server_thread.joinable()) {
            server_thread.join();
        }
    }

    /**
     * @brief 更新指定哈希值的包数
     * @param hashVal 网络流的哈希值
     * @return 哈希表中当前的会话数（流数）
     * @details 增加给定流的包数。如果流达到包数阈值且尚未被推理，
     *          将其添加到推理队列。为之前未见过的流创建新条目。
     */
    long long updatePacketCount(uint32_t hashVal) {
        std::lock_guard<std::mutex> table_lock(hashTable_mutex);
        
        // 检查哈希表大小是否超过限制
        if (hashTable.size() >= MAX_HASH_TABLE_SIZE && hashTable.find(hashVal) == hashTable.end()) {
            log(LogLevel::WARNING, "哈希表已达到最大容量限制");
            return static_cast<long long>(MAX_HASH_TABLE_SIZE);
        }
        
        auto it = hashTable.find(hashVal);
        if (it == hashTable.end()) {
            // 为未见过的流创建新条目
            hashTable[hashVal] = HashEntry();
            hashTable[hashVal].packetCount = 1;
        } 
        else if (it->second.packetCount < PACKET_THRESHOLD && !it->second.isInferred) {
            // 增加现有流的包数
            ++(it->second.packetCount);
            
            // 如果达到阈值，加入待推理队列
            if (it->second.packetCount >= PACKET_THRESHOLD) {
                std::lock_guard<std::mutex> queue_lock(queue_mutex);
                inferenceQueue.push(hashVal);
            }
        }
        return static_cast<long long>(hashTable.size());
    }

    /**
     * @brief 获取待推理的哈希值
     * @return 准备推理的哈希值向量（最多MAX_SEND_ONCE个条目）
     * @details 从推理队列中检索最多MAX_SEND_ONCE个哈希值。
     *          线程安全操作，从队列中移除条目。
     */
    std::vector<uint32_t> getHashesToInfer() {
        std::vector<uint32_t> result;
        std::lock_guard<std::mutex> queue_lock(queue_mutex);
        
        // 计算要取出的元素数量
        size_t count = std::min(inferenceQueue.size(), static_cast<size_t>(MAX_SEND_ONCE));
        result.reserve(count);  // 预分配空间
        
        // 一次性取出指定数量的元素
        for (size_t i = 0; i < count; ++i) {
            result.push_back(inferenceQueue.front());
            inferenceQueue.pop();
        }
        
        return result;
    }

    /**
     * @brief 标记某个哈希值为已推理
     * @param hashVal 要标记为已推理的哈希值
     * @details 设置指定流的推理标志，防止其再次被添加到推理队列
     */
    void markAsInferred(uint32_t hashVal) {
        std::lock_guard<std::mutex> lock(hashTable_mutex);
        auto it = hashTable.find(hashVal);
        if (it != hashTable.end()) {
            it->second.isInferred = true;
        }
    }

    /**
     * @brief 与Python推理客户端通信
     * @details 检索准备推理的哈希值并将其发送到连接的Python客户端。
     *          将成功发送的哈希值标记为已推理。
     * @throws std::runtime_error 如果与Python客户端通信失败
     */
    void talk_to_python() {
        auto hashesToBeInferred = getHashesToInfer();
        if (hashesToBeInferred.empty()) {
            return; // 如果没有需要推理的数据，直接返回
        }

        bool isSendSuccess = server.send_vector(hashesToBeInferred);
        if(isSendSuccess) {
            for(auto hash : hashesToBeInferred) {
                markAsInferred(hash);
            }
            log(LogLevel::INFO, "成功发送 " + std::to_string(hashesToBeInferred.size()) + " 个哈希值到Python客户端");
        } else {
            log(LogLevel::ERROR, "发送失败");
            throw std::runtime_error("与Python客户端通信失败");
        }
    }

    // 注释掉的实用函数，供将来可能使用：
    
    // /**
    //  * @brief 计算哈希表中元素的数量（hash 数）
    //  * @return 当前存储的哈希条目数量
    //  */
    // size_t getHashCount() const {
    //     std::lock_guard<std::mutex> lock(hashTable_mutex);
    //     return hashTable.size();
    // }

    // /**
    //  * @brief 估算整体内存占用
    //  * @return 估计的内存使用量（字节）
    //  * @details 根据条目数量及其大小计算近似内存消耗
    //  */
    // size_t getEstimatedMemoryUsage() const {
    //     size_t keySize = sizeof(uint32_t);
    //     size_t valueSize = sizeof(HashEntry);
    //     size_t elementSize = keySize + valueSize;
    //     size_t elementCount = hashTable.size();
    //     return elementCount * elementSize;
    // }
};
