#include <PcapLiveDeviceList.h>
#include <Packet.h>
#include <iostream>
#include <getopt.h>
#include "headers/operator_UniAttr.h"
#include <IPv4Layer.h>
#include <PcapFileDevice.h>
#include <chrono>

void onPacketArrives(pcpp::RawPacket *packet, pcpp::PcapLiveDevice *dev, void *cookie)
{
	// 创建Packet对象
	pcpp::Packet parsedPacket(packet);

    // 将void*转换成operator_UniAttr*，防止编译器报错
    operator_UniAttr* operator_p  = (operator_UniAttr*)cookie;

    // 只处理IPv4地址
    if (parsedPacket.isPacketOfType(pcpp::IPv4))
    {	
    // 准备搜集算子
    operator_p->haddle_packet(&parsedPacket);
    }
}

int main(int argc, char *argv[])
{
    // 默认网卡名
	std::string interfaceNameOrIP = "enp7s0";
	int opt;

	while ((opt = getopt(argc, argv, "i:")) != -1)
	{
		switch (opt)
		{
		case 'i':
			interfaceNameOrIP = optarg;
			break;
		default: /* '?' */
			std::cerr << "Usage: " << argv[0] << " [-i interfaceNameOrIP]" << std::endl;
			exit(EXIT_FAILURE);
		}
	}

	// 获取网卡设备
	pcpp::PcapLiveDevice *dev = pcpp::PcapLiveDeviceList::getInstance().getPcapLiveDeviceByIpOrName(interfaceNameOrIP);

	// 检查设备是否存在
	if (dev == nullptr)
	{
		std::cerr << "Cannot find device" << std::endl;
		return 1;
	}

	// 打开设备
	if (!dev->open())
	{
		std::cerr << "Cannot open device" << std::endl;
		return 1;
	}

    
    // 初始化包处理器
    operator_UniAttr op_uni_attr;
	
    // 开始捕获数据包，onPacketArrives处理包,op_uni_attr为传递的指针
	dev->startCapture(onPacketArrives, &op_uni_attr);

	//=====================================================捕获一段时间的数据包，例如10秒===============================================
	std::this_thread::sleep_for(std::chrono::seconds(20));

	// 停止捕获
	dev->stopCapture();

    // 保存表征
    op_uni_attr.to_csv();

	// 关闭设备
	dev->close();

	return 0;
}