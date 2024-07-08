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

void main(){
	std::cout<<pcpp::getNumOfCores()<<std::endl;
}