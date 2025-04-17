// 维护哪些流hash已经被推理，哪些应该被推理
#include <iostream>
#include <unordered_map>
#include <vector>

// 定义表中的每个条目的结构体
struct HashEntry {
    int packetCount;  // 包数
    bool isInferred;  // 是否已经被推理
};

// 维护哈希表的类
class HashTableManager {
private:
    std::unordered_map<uint32_t, HashEntry> hashTable;  // 存储哈希表数据

public:
    // 构造函数
    HashTableManager() {
    }

    // 更新指定哈希值的包数
    void updatePacketCount(uint32_t hashVal) {
        auto it = hashTable.find(hashVal);
        if (it == hashTable.end()) {
            //若指定的哈希值不存在于哈希表中，就会创建一个新的条目，且将包数初始化为 1，推理状态初始化为 false
            hashTable[hashVal] = {1, false};
        } else if (it->second.packetCount < 100) {
            ++(it->second.packetCount);
        }
    }

    // 查找满足没有被推理并且包数达到 100 的哈希值
    std::vector<uint32_t> findUninferredHashesWith100Packets() {
        std::vector<uint32_t> result;
        for (const auto& entry : hashTable) {
            if (!entry.second.isInferred && entry.second.packetCount >= 100) {
                result.push_back(entry.first);
                markAsInferred(entry.first); // 假设都能被推理，标记为已推理
            }
        }
        return result;
    }

    // 标记某个哈希值为已推理
    void markAsInferred(uint32_t hashVal) {
        auto it = hashTable.find(hashVal);
        if (it != hashTable.end()) {
            it->second.isInferred = true;
        }
    }


    // 计算哈希表中元素的数量（hash 数）
    size_t getHashCount() const {
        return hashTable.size();
    }

    
    // 估算整体内存占用
    size_t getEstimatedMemoryUsage() const {
        // 一个键（uint32_t）的大小
        size_t keySize = sizeof(uint32_t);
        // 一个值（HashEntry）的大小
        size_t valueSize = sizeof(HashEntry);
        // 每个元素的大小
        size_t elementSize = keySize + valueSize;
        // 哈希表中元素的数量
        size_t elementCount = hashTable.size();
        // 整体内存占用
        return elementCount * elementSize;
    }
};