#include <iostream>
#include <chrono>
#include <ctime>
int main() {
    // 获取当前系统时间的时间点
    std::chrono::system_clock::time_point now = std::chrono::system_clock::now();

    // 将时间点转换为时间结构体
    std::time_t now_time = std::chrono::system_clock::to_time_t(now);

    // 将时间结构体转换为本地时间
    std::tm* local_time = std::localtime(&now_time);

    // 输出当前的日期和时间
    std::cout << "Current DateTime: ";
    std::cout << (local_time->tm_year + 1900) << "-" << (local_time->tm_mon + 1) << "-" << local_time->tm_mday << " ";
    std::cout << local_time->tm_hour << ":" << local_time->tm_min << ":" << local_time->tm_sec << std::endl;
    
    auto now2 = std::chrono::system_clock::now();
    auto microseconds = std::chrono::duration_cast<std::chrono::seconds>(now2.time_since_epoch()).count();
    while (1)
    {
        if (microseconds!= std::chrono::duration_cast<std::chrono::seconds>(std::chrono::system_clock::now().time_since_epoch()).count())
        {
            std::cout<<microseconds<<std::endl;
            now2 = std::chrono::system_clock::now();
            microseconds = std::chrono::duration_cast<std::chrono::seconds>(now2.time_since_epoch()).count();
        }
    }
    
    return 0;
}