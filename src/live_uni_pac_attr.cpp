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
#define EXIT_WITH_ERROR(reason) do { \
	std::cout << std::endl << "ERROR: " << reason << std::endl << std::endl; \
	exit(1); \
	} while(0)

#define numOfCaptureThreads 4

ThreadPool pool(16); 
long long packet_count1;
long long packet_count2; 
std::atomic<long long> packet_count3;

void onPacketArrives(pcpp::RawPacket *packet, uint32_t numOfPackets, uint8_t threadId,pcpp::PfRingDevice *dev, void *cookie)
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

pcpp::PfRingDevice* init(std::string interfaceNameOrIP = "enp7s0")
{
	// 获取网卡设备
	pcpp::PfRingDevice* device = pcpp::PfRingDeviceList::getInstance().getPfRingDeviceByName(interfaceNameOrIP);

	// if (!device->openMultiRxChannels(numOfCaptureThreads, pcpp::PfRingDevice::PerFlow))
	if (!device->openSingleRxChannel(0))
			EXIT_WITH_ERROR("Couldn't open " << numOfCaptureThreads << " RX channels on interface '" << device->getDeviceName() << "'");

	return device;
}

void startCapture(pcpp::PfRingDevice *device, packet_handler *_op_uni_attr)
{
	pcpp::CoreMask coreMask = 0;
	int threadId = 0;
	int threadCount = 0;
	// coreMask update
	while (threadCount < numOfCaptureThreads)
	{
		// 当前的线程ID是否与设备当前核心ID相同
		if (pcpp::SystemCores::IdToSystemCore[threadId].Id != device->getCurrentCoreId().Id)
		{
			coreMask |= pcpp::SystemCores::IdToSystemCore[threadId].Mask;			// 如果不同，则使用该核心，从而提高使用效率
			threadCount++;
		}

		threadId++;
	}

	std::cout<<"开始捕获流量.."<<std::endl;

	// if (!device->startCaptureMultiThread(onPacketArrives,nullptr,coreMask))
	// {
	// 	EXIT_WITH_ERROR("Couldn't start capturing on core mask 0x" << std::hex << coreMask << " on interface '" << device->getDeviceName() << "'");
	// }
		if (!device->startCaptureSingleThread(onPacketArrives,nullptr))
	{
		EXIT_WITH_ERROR("Couldn't start capturing on core mask 0x" << std::hex << coreMask << " on interface '" << device->getDeviceName() << "'");
	}
	return;
}
void stopCapture(pcpp::PfRingDevice *device)
{
	// 停止捕获
	device->stopCapture();

	// 关闭设备
	device->close();
	std::cout<<"停止捕获流量..."<<std::endl;

}

// 全局变量注册
pcpp::PfRingDevice *dev ;
//packet_handler *op_uni_attr;
volatile sig_atomic_t is_stop = 0;
// int totalNumOfCores = pcpp::getNumOfCores();
// int numOfCaptureThreads = totalNumOfCores-4;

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
	while(!is_stop){std::this_thread::sleep_for(std::chrono::seconds(1));};
	return 0;
}