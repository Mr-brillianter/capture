#include <iostream>
#include <IPv4Layer.h>
#include <Packet.h>
#include <PcapFileDevice.h>
#include "headers/operator_UniAttr.h"
#include <chrono>


int main(int argc, char* argv[])
{	
	// 输入一个pcap的path, TODO:输入2：算子类型
	if (argc!=2)
	{
		std::cerr <<"params count wrong"<<std::endl;
	}
	
	// 打开pcap文件，获得reader
	pcpp::PcapFileReaderDevice reader(argv[1]);
	if (!reader.open())
	{
		std::cerr << "Error opening the pcap file" << std::endl;
		return 1;
	}

	// 判断能否读包
	pcpp::RawPacket rawPacket;
	if (!reader.getNextPacket(rawPacket))
	{
		std::cerr << "Couldn't read the first packet in the file" << std::endl;
		return 1;
	}
// =======================================================
	Operator_flow_len_seq op_flow_len_seq;

	while(reader.getNextPacket(rawPacket))
	{
		pcpp::Packet parsedPacket(&rawPacket);

		// verify the packet is IPv4
		if (parsedPacket.isPacketOfType(pcpp::IPv4))
		{	
			// 准备搜集算子
			op_flow_len_seq.haddle_packet(parsedPacket);
		}
		
	}
	op_flow_len_seq.to_csv();
// =======================================================

	return 0;
}
