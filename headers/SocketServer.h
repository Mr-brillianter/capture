#include <iostream>
#include <cstring>
#include <sys/socket.h>
#include <arpa/inet.h>
#include <unistd.h>

#define PORT 8888
#define BUFFER_SIZE 1024

class SocketServer {
private:
    int server_fd;
    int new_socket;
    struct sockaddr_in address;
    int addrlen;

public:
    SocketServer() : server_fd(-1), new_socket(-1), addrlen(sizeof(address)) {
        memset(&address, 0, sizeof(address));
    }

    // 初始化服务器
    bool init() {
        int opt = 1;
        // 创建套接字文件描述符
        if ((server_fd = socket(AF_INET, SOCK_STREAM, 0)) == 0) {
            std::cerr << "socket failed" << std::endl;
            return false;
        }
        // 设置套接字选项
        if (setsockopt(server_fd, SOL_SOCKET, SO_REUSEADDR | SO_REUSEPORT, &opt, sizeof(opt))) {
            std::cerr << "setsockopt" << std::endl;
            return false;
        }
        address.sin_family = AF_INET;
        address.sin_addr.s_addr = INADDR_ANY;
        address.sin_port = htons(PORT);
        // 绑定套接字到指定地址和端口
        if (bind(server_fd, (struct sockaddr *)&address, sizeof(address)) < 0) {
            std::cerr << "bind failed" << std::endl;
            return false;
        }
        // 监听连接
        if (listen(server_fd, 3) < 0) {
            std::cerr << "listen" << std::endl;
            return false;
        }
        std::cout << "Server listening on port " << PORT << std::endl;
        return true;
    }

    // 接受连接
    bool accept_connection() {
        if ((new_socket = accept(server_fd, (struct sockaddr *)&address, (socklen_t*)&addrlen)) < 0) {
            std::cerr << "accept" << std::endl;
            return false;
        }
        std::cout << "Accepted connection" << std::endl;
        return true;
    }

    // 接收消息
    ssize_t receive(char *buffer, size_t buffer_size) {
        return recv(new_socket, buffer, buffer_size, 0);
    }

    // 发送消息
    ssize_t send(const char *message) {
        return ::send(new_socket, message, strlen(message), 0);
    }

    // 发送 std::vector<uint32_t> 数据
    bool send_vector(const std::vector<uint32_t>& data) {
        size_t size = data.size();

        try
        {
            // 先发送数据大小
            if (::send(new_socket, &size, sizeof(size), 0) != static_cast<ssize_t>(sizeof(size))) {
                std::cerr << "Failed to send vector size" << std::endl;
                return false;
            }
            // 再发送数据内容
            if (::send(new_socket, data.data(), size * sizeof(uint32_t), 0) != static_cast<ssize_t>(size * sizeof(uint32_t))) {
                std::cerr << "Failed to send vector data" << std::endl;
                return false;
            }
        }
        catch(const std::exception& e)
        {
            std::cerr << e.what() << ',数据丢失\n';
        }
        return true;
    }

    // 关闭连接
    void close() {
        if (new_socket != -1) {
            ::close(new_socket);
            new_socket = -1;
        }
        if (server_fd != -1) {
            ::close(server_fd);
            server_fd = -1;
        }
        std::cout << "Connection closed" << std::endl;
    }

    ~SocketServer() {
        // 自动关闭连接
        close();
    }
};



// int main() {
//     SocketServer server;
//     if (!server.init()) {
//         return 1;
//     }
//     if (!server.accept_connection()) {
//         return 1;
//     }
//     char buffer[BUFFER_SIZE] = {0};
//     // 接收消息
//     ssize_t bytes_received = server.receive(buffer, BUFFER_SIZE);
//     if (bytes_received > 0) {
//         std::cout << "Received from client: " << buffer << std::endl;
//     }
//     // 发送消息
//     const char *response = "Hello from C++ server!";
//     server.send(response);
//     return 0;
// }
    