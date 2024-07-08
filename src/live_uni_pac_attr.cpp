#include <PcapLiveDeviceList.h>
#include <Packet.h>
#include <iostream>
#include <getopt.h>
#include "headers/packet_handler.h"
#include <IPv4Layer.h>
#include <PcapFileDevice.h>
#include <chrono>
#include <signal.h>
#include "headers/ThreadPool.h"

ThreadPool pool(16); 
long long packet_count1;
long long packet_count2; 
std::atomic<long long> packet_count3;

void onPacketArrives(pcpp::RawPacket *packet, pcpp::PcapLiveDevice *dev, void *cookie)
{
				packet_count1++;
			// if (packet_count1%20000==0)
			// {
			// 	std::cout<<"包数量"<<packet_count1<<std::endl;
			// }
	pool.enqueue([packet, dev, cookie] {
        // 创建Packet对象
        pcpp::Packet parsedPacket(packet);
        // 将void*转换成packet_handler*，防止编译器报错
        static thread_local packet_handler local_handler; // thread-local instance
		// static thread_local long long packet_count3;

		//std::cout << " (Thread ID: " << std::this_thread::get_id() << ")" << std::endl;
        // 只处理IPv4地址
        if (parsedPacket.isPacketOfType(pcpp::IPv4)) {
			packet_count2++;
			packet_count3++;
			// if (packet_count3%20000==0)
			// {
			// 	std::cout<< std::this_thread::get_id()<<packet_count1<<std::endl;
			// }
            // 准备处理包
            local_handler.haddle_packet(&parsedPacket);
        }
    });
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

void startCapture(pcpp::PcapLiveDevice *device, packet_handler *_op_uni_attr)
{
	// 打开设备
	if (!device->open())
	{
		std::cerr << "Cannot open device" << std::endl;
		return;
	}
    std::vector< std::future<int> > results;

	// 开始捕获数据包，onPacketArrives处理包,op_uni_attr为传递的指针
	device->startCapture(onPacketArrives, nullptr);
	std::cout<<"开始捕获流量.."<<std::endl;
	return;
}
void stopCapture(pcpp::PcapLiveDevice *device)
{
	// 停止捕获
	device->stopCapture();

	// 关闭设备
	device->close();
	std::cout<<"停止捕获流量..."<<std::endl;

}

// 全局变量注册
pcpp::PcapLiveDevice *dev ;
//packet_handler *op_uni_attr;
volatile sig_atomic_t is_stop = 0;

void signal_handler(int signum) {
    stopCapture(dev);
	pool.shutdown();
	std::cout<<"捕获总包数量"<<packet_count1<<std::endl;
	std::cout<<"处理包数量"<<packet_count2<<std::endl;
	std::cout<<"count3数量"<<packet_count3<<std::endl;
	is_stop=1;
}

int main(int argc, char *argv[])
{
	signal(SIGINT, signal_handler);
	// 初始化
	//op_uni_attr = new packet_handler();
	dev = init("enp7s0");

	startCapture(dev, nullptr);
	// std::this_thread::sleep_for(std::chrono::seconds(20));	//捕获一段时间的数据包，例如20秒
	while(!is_stop){std::this_thread::sleep_for(std::chrono::seconds(1));};
	return 0;
}