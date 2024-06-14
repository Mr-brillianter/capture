#include <PcapLiveDeviceList.h>
#include <Packet.h>
#include <iostream>
#include <getopt.h>
#include <IPv4Layer.h>
#include <PcapFileDevice.h>
#include <chrono>
#include "headers/packet_attribute.h"

void onPacketArrives(pcpp::RawPacket* packet, pcpp::PcapLiveDevice *dev, void *cookie)
{
	// 创建Packet对象
	pcpp::Packet parsedPacket(packet);

	int *no_use = (int *)cookie;

	// 只处理IPv4地址
	if (parsedPacket.isPacketOfType(pcpp::IPv4))
	{
		if (parsedPacket.isPacketOfType(pcpp::TCP))
		{
			tcp_attribute PacAttr(&parsedPacket);
			PacAttr.attr2json();
			PacAttr.json2db();
		}
		else if(parsedPacket.isPacketOfType(pcpp::UDP))
		{
			udp_attribute PacAttr(&parsedPacket);
			PacAttr.attr2json();
			PacAttr.json2db();
		}
		else if (parsedPacket.isPacketOfType(pcpp::ICMP))
		{
			icmp_attribute PacAttr(&parsedPacket);
			PacAttr.attr2json();
			PacAttr.json2db();
		}
		

	}
}

pcpp::PcapLiveDevice* init(std::string interfaceNameOrIP = "enp7s0")
{
	// 获取网卡设备
	pcpp::PcapLiveDevice* device = pcpp::PcapLiveDeviceList::getInstance().getPcapLiveDeviceByIpOrName(interfaceNameOrIP);

	// 检查设备是否存在
	if (device == nullptr)
	{
		std::cerr << "Cannot find device" << std::endl;
	}
	return device;
}




















void startCapture(pcpp::PcapLiveDevice *device,int* ptr_null)
{
	// 打开设备
	if (!device->open())
	{
		std::cerr << "Cannot open device" << std::endl;
		return;
	}
	// 开始捕获数据包，onPacketArrives处理包
	device->startCapture(onPacketArrives,ptr_null);

	return;
}
void stopCapture(pcpp::PcapLiveDevice *device)
{
	// std::cout<<"包个数："<<_op_uni_attr->packet_count<<std::endl;
	// 停止捕获
	device->stopCapture();

	// 关闭设备
	device->close();
}

int main(int argc, char *argv[])
{
	
	// 初始化
	pcpp::PcapLiveDevice *dev = init("enp7s0");
	int* ptr_null=new int(10);

	startCapture(dev,ptr_null);
	std::this_thread::sleep_for(std::chrono::seconds(20));	//捕获一段时间的数据包，例如10秒
	stopCapture(dev);
	delete ptr_null;

	return 0;
}