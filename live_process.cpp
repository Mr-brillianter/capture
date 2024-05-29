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
	operator_UniAttr *operator_p = (operator_UniAttr *)cookie;

	// 只处理IPv4地址
	if (parsedPacket.isPacketOfType(pcpp::IPv4))
	{
		// 准备处理包
		operator_p->haddle_packet(&parsedPacket);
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

void startCapture(pcpp::PcapLiveDevice *device, operator_UniAttr *_op_uni_attr)
{
	// 打开设备
	if (!device->open())
	{
		std::cerr << "Cannot open device" << std::endl;
		return;
	}

	// 开始捕获数据包，onPacketArrives处理包,op_uni_attr为传递的指针
	device->startCapture(onPacketArrives, _op_uni_attr);

	return;
}
void stopCapture(pcpp::PcapLiveDevice *device, operator_UniAttr *_op_uni_attr)
{
	// 停止捕获
	device->stopCapture();

	// 保存表征
	_op_uni_attr->to_csv();

	// 关闭设备
	device->close();
}

int main(int argc, char *argv[])
{
	
	// 初始化
	operator_UniAttr *op_uni_attr = new operator_UniAttr();
	pcpp::PcapLiveDevice *dev = init("enp7s0");

	startCapture(dev, op_uni_attr);
	//=====================================================捕获一段时间的数据包，例如10秒===============================================
	std::this_thread::sleep_for(std::chrono::seconds(10));

	stopCapture(dev, op_uni_attr);
	
	delete op_uni_attr;

	return 0;
}