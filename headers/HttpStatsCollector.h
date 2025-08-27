/**
 * @file HttpStatsCollector.h
 * @brief HTTP统计信息收集器
 * @details 从HttpStatsCollector.h修改而来。此文件定义了用于收集HTTP流量统计信息的结构和类，
 *          包括HTTP请求、响应、流量速率等各种统计数据的收集和计算。
 * @author 网络流量分析团队
 * @date 2024
 * @version 1.0
 */

#pragma once

#include <map>
#include <sstream>
#include "HttpLayer.h"
#include "TcpLayer.h"
#include "IPv4Layer.h"
#include "PayloadLayer.h"
#include "PacketUtils.h"
#include "SystemUtils.h"

/**
 * @struct Rate
 * @brief 用于封装速率统计的辅助结构体
 * @details 包含当前周期速率和总体速率的统计信息
 */
struct Rate
{
	double currentRate; /**< @brief 周期性速率 */
	double totalRate;	/**< @brief 总体速率 */

	/**
	 * @brief 清空速率统计数据
	 * @details 将当前速率和总体速率重置为0
	 */
	void clear()
	{
		currentRate = 0;
		totalRate = 0;
	}
};

/**
 * @struct HttpGeneralStats
 * @brief 用于收集HTTP通用统计信息的结构体
 * @details 包含HTTP流数量、事务数量、包数量、流量大小等各种统计指标
 */
struct HttpGeneralStats
{
	int numOfHttpFlows; /**< @brief HTTP流的总数 */
	Rate httpFlowRate; /**< @brief HTTP流的速率 */
	int numOfHttpPipeliningFlows; /**< @brief 包含至少一个HTTP管道化事务的HTTP流总数 */
	int numOfHttpTransactions; /**< @brief HTTP事务的总数 */
	Rate httpTransactionsRate; /**< @brief HTTP事务的速率 */
	double averageNumOfHttpTransactionsPerFlow; /**< @brief 每个流的平均HTTP事务数 */
	int numOfHttpPackets; /**< @brief HTTP包的总数 */
	Rate httpPacketRate; /**< @brief HTTP包的速率 */
	double averageNumOfPacketsPerFlow; /**< @brief 每个流的平均HTTP包数 */
	int amountOfHttpTraffic; /**< @brief HTTP流量总字节数 */
	double averageAmountOfDataPerFlow; /**< @brief 每个流的平均HTTP流量 */
	Rate httpTrafficRate; /**< @brief HTTP流量速率 */
	double sampleTime; /**< @brief 统计收集总时间 */

	/**
	 * @brief 清空所有统计数据
	 * @details 将所有统计指标重置为初始值
	 */
	void clear()
	{
		numOfHttpFlows = 0;
		httpFlowRate.clear();
		numOfHttpPipeliningFlows = 0;
		numOfHttpTransactions = 0;
		httpTransactionsRate.clear();
		averageNumOfHttpTransactionsPerFlow = 0;
		numOfHttpPackets = 0;
		httpPacketRate.clear();
		averageNumOfPacketsPerFlow = 0;
		amountOfHttpTraffic = 0;
		averageAmountOfDataPerFlow = 0;
		httpTrafficRate.clear();
		sampleTime = 0;
	}
};

/**
 * @struct HttpMessageStats
 * @brief 用于收集HTTP消息统计信息的基础结构体
 * @details 提供HTTP消息（请求/响应）的基本统计信息收集功能
 */
struct HttpMessageStats
{
	int numOfMessages; /**< @brief 该类型HTTP消息的总数（请求/响应） */
	Rate messageRate; /**< @brief 该类型HTTP消息的速率 */
	int totalMessageHeaderSize; /**< @brief 消息头的总大小（字节） */
	double averageMessageHeaderSize; /**< @brief 平均消息头大小 */

	/**
	 * @brief 虚析构函数
	 * @details 确保派生类能够正确析构
	 */
	virtual ~HttpMessageStats() {}

	/**
	 * @brief 清空消息统计数据
	 * @details 将所有消息统计指标重置为初始值
	 */
	virtual void clear()
	{
		numOfMessages = 0;
		messageRate.clear();
		totalMessageHeaderSize = 0;
		averageMessageHeaderSize = 0;
	}
};

/**
 * @struct HttpRequestStats
 * @brief 用于收集所有HTTP请求统计信息的结构体
 * @details 继承自HttpMessageStats，添加了HTTP方法和主机名的统计功能
 */
struct HttpRequestStats : HttpMessageStats
{
	std::map<pcpp::HttpRequestLayer::HttpMethod, int> methodCount; /**< @brief 统计流量中不同HTTP方法的映射表 */
	std::map<std::string, int> hostnameCount; /**< @brief 统计流量中主机名的映射表 */

	/**
	 * @brief 清空请求统计数据
	 * @details 清空基类数据并重置方法和主机名统计
	 */
	void clear()
	{
		HttpMessageStats::clear();
		methodCount.clear();
		hostnameCount.clear();
	}
};

/**
 * @struct HttpResponseStats
 * @brief 用于收集所有HTTP响应统计信息的结构体
 * @details 继承自HttpMessageStats，添加了状态码、内容类型和内容长度的统计功能
 */
struct HttpResponseStats : HttpMessageStats
{
	std::map<std::string, int> statusCodeCount; /**< @brief 统计流量中不同状态码的映射表 */
	std::map<std::string, int> contentTypeCount; /**< @brief 统计流量中内容类型的映射表 */
	int numOfMessagesWithContentLength; /**< @brief 包含"content-length"字段的响应总数 */
	int totalContentLengthSize; /**< @brief 从包含"content-length"字段的响应中提取的总正文大小 */
	double averageContentLengthSize; /**< @brief 平均正文大小 */

	/**
	 * @brief 清空响应统计数据
	 * @details 清空基类数据并重置状态码、内容类型等统计
	 */
	void clear()
	{
		HttpMessageStats::clear();
		numOfMessagesWithContentLength = 0;
		totalContentLengthSize = 0;
		averageContentLengthSize = 0;
		statusCodeCount.clear();
		contentTypeCount.clear();
	}
};

/**
 * @class HttpStatsCollector
 * @brief HTTP统计信息收集器
 * @details 应该为每个到达的包调用，并定期调用以计算速率。
 *          收集HTTP流量的各种统计信息，包括请求、响应、流量速率等。
 */
class HttpStatsCollector
{
public:

	/**
	 * @brief 构造函数 - 清空所有结构
	 * @details 初始化统计收集器并清空所有统计数据
	 */
	explicit HttpStatsCollector()
	{
		clear();
	}

	/**
	 * @brief 为单个包收集统计信息
	 * @param httpPacket 要处理的HTTP包指针
	 * @details 分析包的类型（请求/响应）并收集相应的统计信息
	 */
	void collectStats(pcpp::Packet* httpPacket)
	{
		// 验证包是否为TCP
		if (!httpPacket->isPacketOfType(pcpp::TCP))
			return;

		// 验证包是否为80端口
		pcpp::TcpLayer* tcpLayer = httpPacket->getLayerOfType<pcpp::TcpLayer>();

		// 收集此包的HTTP流量统计信息
		uint32_t hashVal = collectHttpTrafficStats(httpPacket);

		// 如果包是HTTP请求 - 收集此包的HTTP请求统计信息
		if (httpPacket->isPacketOfType(pcpp::HTTPRequest))
		{
			pcpp::HttpRequestLayer* req = httpPacket->getLayerOfType<pcpp::HttpRequestLayer>();
			pcpp::TcpLayer* tcpLayer1 = httpPacket->getLayerOfType<pcpp::TcpLayer>();
			collectHttpGeneralStats(tcpLayer1, req, hashVal);
			collectRequestStats(req);
		}
		// 如果包是HTTP响应 - 收集此包的HTTP响应统计信息
		else if (httpPacket->isPacketOfType(pcpp::HTTPResponse))
		{
			pcpp::HttpResponseLayer* res = httpPacket->getLayerOfType<pcpp::HttpResponseLayer>();
			pcpp::TcpLayer* tcpLayer1 = httpPacket->getLayerOfType<pcpp::TcpLayer>();
			collectHttpGeneralStats(tcpLayer1, res, hashVal);
			collectResponseStats(res);
		}

		// 计算当前采样时间，即从开始时间到当前时间的时间跨度
		m_GeneralStats.sampleTime = getCurTime() - m_StartTime;
	}
	
	/**
	 * @brief 计算速率。应该定期调用
	 * @details 计算当前速率和总体速率，更新所有速率相关的统计信息
	 */
	void calcRates()
	{
		// 获取当前机器时间
		double curTime = getCurTime();

		// 获取从上次速率计算到现在的时间
		double diffSec = curTime - m_LastCalcRateTime;

		// 计算当前速率，即从上次速率计算到现在的变化除以经过的时间
		if (diffSec != 0)
		{
			m_GeneralStats.httpTrafficRate.currentRate = (m_GeneralStats.amountOfHttpTraffic - m_PrevGeneralStats.amountOfHttpTraffic) / diffSec;
			m_GeneralStats.httpPacketRate.currentRate = (m_GeneralStats.numOfHttpPackets - m_PrevGeneralStats.numOfHttpPackets) / diffSec;
			m_GeneralStats.httpFlowRate.currentRate = (m_GeneralStats.numOfHttpFlows - m_PrevGeneralStats.numOfHttpFlows) / diffSec;
			m_GeneralStats.httpTransactionsRate.currentRate = (m_GeneralStats.numOfHttpTransactions - m_PrevGeneralStats.numOfHttpTransactions) / diffSec;
			m_RequestStats.messageRate.currentRate = (m_RequestStats.numOfMessages - m_PrevRequestStats.numOfMessages) / diffSec;
			m_ResponseStats.messageRate.currentRate = (m_ResponseStats.numOfMessages - m_PrevResponseStats.numOfMessages) / diffSec;
		}

		// 获取从统计收集开始到现在的时间
		double diffSecTotal = curTime - m_StartTime;

		// 计算总体速率，即从统计收集开始到现在的变化除以经过的总时间
		if (diffSecTotal != 0)
		{
			m_GeneralStats.httpTrafficRate.totalRate = m_GeneralStats.amountOfHttpTraffic / diffSecTotal;
			m_GeneralStats.httpPacketRate.totalRate = m_GeneralStats.numOfHttpPackets / diffSecTotal;
			m_GeneralStats.httpFlowRate.totalRate = m_GeneralStats.numOfHttpFlows / diffSecTotal;
			m_GeneralStats.httpTransactionsRate.totalRate = m_GeneralStats.numOfHttpTransactions / diffSecTotal;
			m_RequestStats.messageRate.totalRate = m_RequestStats.numOfMessages / diffSecTotal;
			m_ResponseStats.messageRate.totalRate = m_ResponseStats.numOfMessages / diffSecTotal;
		}

		// 保存当前数字以供下次速率计算使用
		m_PrevGeneralStats = m_GeneralStats;
		m_PrevRequestStats = m_RequestStats;
		m_PrevResponseStats = m_ResponseStats;

		// 保存当前时间以供下次速率计算使用
		m_LastCalcRateTime = curTime;
	}

	/**
	 * @brief 清空到目前为止收集的所有统计信息
	 * @details 重置所有统计数据并重新初始化时间戳
	 */
	void clear()
	{
		m_GeneralStats.clear();
		m_PrevGeneralStats.clear();
		m_RequestStats.clear();
		m_PrevRequestStats.clear();
		m_ResponseStats.clear();
		m_PrevResponseStats.clear();
		m_LastCalcRateTime = getCurTime();
		m_StartTime = m_LastCalcRateTime;
	}

	/**
	 * @brief 获取HTTP通用统计信息
	 * @return HTTP通用统计信息的引用
	 */
	HttpGeneralStats& getGeneralStats() { return m_GeneralStats; }

	/**
	 * @brief 获取HTTP请求统计信息
	 * @return HTTP请求统计信息的引用
	 */
	HttpRequestStats& getRequestStats() { return m_RequestStats; }

	/**
	 * @brief 获取HTTP响应统计信息
	 * @return HTTP响应统计信息的引用
	 */
	HttpResponseStats& getResponseStats() { return m_ResponseStats; }

private:

	/**
	 * @struct HttpFlowData
	 * @brief 为每个流收集的辅助数据，用于帮助计算该流的统计信息
	 * @details 跟踪流的事务状态、管道化检测和序列号信息
	 */
	struct HttpFlowData
	{
		int numOfOpenTransactions; /**< @brief 已开始但尚未关闭的事务数（请求已到达但响应尚未到达） */
		pcpp::ProtocolType lastSeenMessage; /**< @brief 此流上最后看到的HTTP消息（请求、响应或都不是）。用于识别HTTP管道化 */
		bool httpPipeliningFlow; /**< @brief 此流上是否识别出HTTP管道化 */
		uint32_t curSeqNumberRequests; /**< @brief 从客户端到服务器的当前TCP序列号。用于识别TCP重传 */
		uint32_t curSeqNumberResponses; /**< @brief 从服务器到客户端的当前TCP序列号。用于识别TCP重传 */

		/**
		 * @brief 清空流数据
		 * @details 重置所有流相关的统计信息
		 */
		void clear()
		{
			numOfOpenTransactions = 0;
			lastSeenMessage = pcpp::UnknownProtocol;
			httpPipeliningFlow = false;
		}
	};

	/**
	 * @brief 收集与每个HTTP包相关的统计信息（请求、响应或任何其他）
	 * @param httpPacket HTTP包指针
	 * @return 此包的流键值
	 * @details 此方法计算并返回此包的流键
	 */
	uint32_t collectHttpTrafficStats(pcpp::Packet* httpPacket)
	{
		pcpp::TcpLayer* tcpLayer = httpPacket->getLayerOfType<pcpp::TcpLayer>();

		// 统计流量
		m_GeneralStats.amountOfHttpTraffic += tcpLayer->getLayerPayloadSize();

		// 统计包数
		m_GeneralStats.numOfHttpPackets++;

		// 为此流计算哈希键，用于流表
		uint32_t hashVal = pcpp::hash5Tuple(httpPacket);

		// 如果流是新流（即尚未在流表中）
		if (m_FlowTable.find(hashVal) == m_FlowTable.end())
		{
			// 统计这个新流
			m_GeneralStats.numOfHttpFlows++;
			m_FlowTable[hashVal].clear();
		}

		// 计算平均值
		if (m_FlowTable.size() != 0)
		{
			m_GeneralStats.averageAmountOfDataPerFlow = (double)m_GeneralStats.amountOfHttpTraffic / (double)m_FlowTable.size();
			m_GeneralStats.averageNumOfPacketsPerFlow = (double)m_GeneralStats.numOfHttpPackets / (double)m_FlowTable.size();
		}

		return hashVal;
	}

	/**
	 * @brief 收集与HTTP消息相关的统计信息（请求或响应）
	 * @param tcpLayer TCP层指针
	 * @param message HTTP消息指针
	 * @param flowKey 流键值
	 * @details 处理HTTP事务的开启和关闭，检测HTTP管道化
	 */
	void collectHttpGeneralStats(pcpp::TcpLayer* tcpLayer, pcpp::HttpMessage* message, uint32_t flowKey)
	{
		// 如果当前打开事务数为负数，说明出现了严重错误
		if (m_FlowTable[flowKey].numOfOpenTransactions < 0)
			return;

		if (message->getProtocol() == pcpp::HTTPRequest)
		{
			// 如果新包序列号小于之前看到的序列号，说明这是重传包，应该忽略
			if (m_FlowTable[flowKey].curSeqNumberRequests >= pcpp::netToHost32(tcpLayer->getTcpHeader()->sequenceNumber))
				return;

			// 新请求 - 增加打开事务数
			m_FlowTable[flowKey].numOfOpenTransactions++;

			// 如果此流上之前看到的消息是HTTP请求且流尚未标记为HTTP管道化 -
			// 将其标记为管道化并增加HTTP管道化流数
			if (!m_FlowTable[flowKey].httpPipeliningFlow && m_FlowTable[flowKey].lastSeenMessage == pcpp::HTTPRequest)
			{
				m_FlowTable[flowKey].httpPipeliningFlow = true;
				m_GeneralStats.numOfHttpPipeliningFlows++;
			}

			// 设置流上最后看到的消息为HTTP请求
			m_FlowTable[flowKey].lastSeenMessage = pcpp::HTTPRequest;

			// 设置最后看到的序列号
			m_FlowTable[flowKey].curSeqNumberRequests = pcpp::netToHost32(tcpLayer->getTcpHeader()->sequenceNumber);
		}
		else if (message->getProtocol() == pcpp::HTTPResponse)
		{
			// 如果新包序列号小于之前看到的序列号，说明这是重传包，应该忽略
			if (m_FlowTable[flowKey].curSeqNumberResponses >= pcpp::netToHost32(tcpLayer->getTcpHeader()->sequenceNumber))
				return;

			// 响应 - 减少打开事务数
			m_FlowTable[flowKey].numOfOpenTransactions--;

			// 如果此流上之前看到的消息是HTTP响应且流尚未标记为HTTP管道化 -
			// 将其标记为管道化并增加HTTP管道化流数
			if (!m_FlowTable[flowKey].httpPipeliningFlow && m_FlowTable[flowKey].lastSeenMessage == pcpp::HTTPResponse)
			{
				m_FlowTable[flowKey].httpPipeliningFlow = true;
				m_GeneralStats.numOfHttpPipeliningFlows++;
			}

			// 设置流上最后看到的消息为HTTP响应
			m_FlowTable[flowKey].lastSeenMessage = pcpp::HTTPResponse;

			if (m_FlowTable[flowKey].numOfOpenTransactions >= 0)
			{
				// 一个事务被关闭 - 增加完整事务数
				m_GeneralStats.numOfHttpTransactions++;

				// 计算每个流的平均事务数
				if (m_FlowTable.size() != 0)
					m_GeneralStats.averageNumOfHttpTransactionsPerFlow = (double)m_GeneralStats.numOfHttpTransactions / (double)m_FlowTable.size();
			}

			// 设置最后看到的序列号
			m_FlowTable[flowKey].curSeqNumberResponses = pcpp::netToHost32(tcpLayer->getTcpHeader()->sequenceNumber);
		}
	}

	/**
	 * @brief 收集与HTTP请求消息相关的统计信息
	 * @param req HTTP请求层指针
	 * @details 统计请求数量、头部大小、主机名和HTTP方法
	 */
	void collectRequestStats(pcpp::HttpRequestLayer* req)
	{
		m_RequestStats.numOfMessages++;
		m_RequestStats.totalMessageHeaderSize += req->getHeaderLen();
		if (m_RequestStats.numOfMessages != 0)
			m_RequestStats.averageMessageHeaderSize = (double)m_RequestStats.totalMessageHeaderSize / (double)m_RequestStats.numOfMessages;

		// 提取主机名并添加到主机名统计映射
		pcpp::HeaderField* hostField = req->getFieldByName(PCPP_HTTP_HOST_FIELD);
		if (hostField != NULL)
			m_RequestStats.hostnameCount[hostField->getFieldValue()]++;

		m_RequestStats.methodCount[req->getFirstLine()->getMethod()]++;
	}

	/**
	 * @brief 收集与HTTP响应消息相关的统计信息
	 * @param res HTTP响应层指针
	 * @details 统计响应数量、头部大小、内容长度、内容类型和状态码
	 */
	void collectResponseStats(pcpp::HttpResponseLayer* res)
	{
		m_ResponseStats.numOfMessages++;
		m_ResponseStats.totalMessageHeaderSize += res->getHeaderLen();
		if (m_ResponseStats.numOfMessages != 0)
			m_ResponseStats.averageMessageHeaderSize = (double)m_ResponseStats.totalMessageHeaderSize / (double)m_ResponseStats.numOfMessages;

		// 提取content-length（如果存在）
		pcpp::HeaderField* contentLengthField = res->getFieldByName(PCPP_HTTP_CONTENT_LENGTH_FIELD);
		if (contentLengthField != NULL)
		{
			m_ResponseStats.numOfMessagesWithContentLength++;
			m_ResponseStats.totalContentLengthSize += atoi(contentLengthField->getFieldValue().c_str());
			if (m_ResponseStats.numOfMessagesWithContentLength != 0)
				m_ResponseStats.averageContentLengthSize = (double)m_ResponseStats.totalContentLengthSize / (double)m_ResponseStats.numOfMessagesWithContentLength;
		}

		// 提取content-type并添加到content-type映射
		pcpp::HeaderField* contentTypeField = res->getFieldByName(PCPP_HTTP_CONTENT_TYPE_FIELD);
		if (contentTypeField != NULL)
		{
			std::string contentType = contentTypeField->getFieldValue();

			// 有时content-type还包含它使用的字符集。
			// 例如："application/javascript; charset=UTF-8"
			// 移除字符集，因为它与这些统计信息无关
			size_t charsetPos = contentType.find(";");
			if (charsetPos != std::string::npos)
				contentType.resize(charsetPos);

			m_ResponseStats.contentTypeCount[contentType]++;
		}

		// 收集状态码 - 从状态码和状态描述创建一个字符串（例如：200 OK）
		std::ostringstream stream;
		stream << res->getFirstLine()->getStatusCodeAsInt();
		std::string statusCode = stream.str() + " " + res->getFirstLine()->getStatusCodeString();
		m_ResponseStats.statusCodeCount[statusCode]++;
	}

	/**
	 * @brief 获取当前时间
	 * @return 当前时间（秒，包含微秒精度）
	 * @details 使用gettimeofday获取高精度时间戳
	 */
	double getCurTime(void)
	{
	    struct timeval tv;

	    gettimeofday(&tv, NULL);

	    return (((double) tv.tv_sec) + (double) (tv.tv_usec / 1000000.0));
	}

	HttpGeneralStats m_GeneralStats;        /**< @brief 当前HTTP通用统计信息 */
	HttpGeneralStats m_PrevGeneralStats;    /**< @brief 上次的HTTP通用统计信息 */
	HttpRequestStats m_RequestStats;        /**< @brief 当前HTTP请求统计信息 */
	HttpRequestStats m_PrevRequestStats;    /**< @brief 上次的HTTP请求统计信息 */
	HttpResponseStats m_ResponseStats;      /**< @brief 当前HTTP响应统计信息 */
	HttpResponseStats m_PrevResponseStats;  /**< @brief 上次的HTTP响应统计信息 */

	std::map<uint32_t, HttpFlowData> m_FlowTable;  /**< @brief 流表，存储每个流的辅助数据 */

	double m_LastCalcRateTime;  /**< @brief 上次计算速率的时间 */
	double m_StartTime;         /**< @brief 统计开始时间 */
};
