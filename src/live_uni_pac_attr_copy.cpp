// #include <PcapLiveDeviceList.h>
#include <PfRingDeviceList.h>
#include <Packet.h>
#include <iostream>
#include <getopt.h>
#include "headers/packet_handler.h"
#include <IPv4Layer.h>
#include <PcapFileDevice.h>
#include <chrono>
#include <signal.h>
#include "headers/ThreadPool.h"

using namespace std;
using namespace pcpp;

int main(int argc, char* argv[])
{
    if (argc != 2)
    {
        cout << "Usage: " << argv[0] << " pcap_file" << endl;
        return 1;
    }

    string pcapFilePath = argv[1];

    // 打开PCAP文件
    PcapFileReaderDevice readerDev(pcapFilePath.c_str());
    if (!readerDev.open())
    {
        cout << "Error opening the pcap file." << endl;
        return 1;
    }

    int ipv4PacketCount = 0;
	int ipv6PacketCount = 0;

    // 逐个读取数据包
    RawPacket rawPacket;
    while (readerDev.getNextPacket(rawPacket))
    {
        // 解析数据包
        Packet parsedPacket(&rawPacket);


		if (parsedPacket.isPacketOfType(pcpp::IPv4)) {
			ipv4PacketCount++;
    	}
		else{
			ipv6PacketCount++;
		}
	}
    // 输出统计结果
    cout << "IPv4 packet count: " << ipv4PacketCount << endl;
    cout << "IPv6 packet count: " << ipv6PacketCount << endl;

    // 关闭PCAP文件
    readerDev.close();

    return 0;
}