#include <iostream>
#include <cstring>
#include <sys/socket.h>
#include <arpa/inet.h>
#include <unistd.h>
#include <vector>
#include <headers/SocketServer.h>
int main() {
    // 初始化 SocketServer 类的实例
    SocketServer server;

    // 调用 init 方法初始化服务器
    if (!server.init()) {
        return 1;
    }

    // 调用 accept_connection 方法接受客户端连接
    if (!server.accept_connection()) {
        return 1;
    }

    // 进入循环，不断发送数据
    std::vector<uint32_t> data = {1, 2, 3, 4, 5};
    while (true) {
        if (server.send_vector(data)) {
            std::cout << "Vector data sent successfully" << std::endl;
        }
        for (size_t i = 0; i < 5; i++)
        {
            std::cout << "Sending data: " << data[0] << ", " << data[1] << ", " << data[2] << ", " << data[3] << ", " << data[4] << std::endl;
        }
        
        data[0]+=1;
        data[1]+=1;
        data[2]+=1;
        data[3]+=1;
        data[4]+=1;
        sleep(2); // 每 2 秒发送一次数据，可以根据需要调整
    }

    // 通常这里不会执行到，因为上面是无限循环
    // 如果需要手动停止服务器，可以添加相应逻辑来跳出循环并关闭连接
    server.close();

    return 0;
}
    
