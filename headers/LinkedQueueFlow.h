#include <iostream>
#include <vector>

// 包的统一表征
struct uniAttrPac
{
    timespec t;           // 达到时间
    int pac_len;          // 包长
    size_t len_load;      // 负载长度
    uint16_t flag_tcp[8]; // tcp标识
    uint16_t len_udp;     // udp长度
};

class NodePacket
{
public:
    uniAttrPac data; // 数据包的数据
    NodePacket *next;

    NodePacket(uniAttrPac data) : data(data), next(nullptr) {} // 构造函数
};

enum ProtocolTrans
{
    tcp,
    udp,
    icmp
};
