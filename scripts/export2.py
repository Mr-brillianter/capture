# 100ms处理一次
import json
import numpy as np
import res2seq 
from elasticsearch import Elasticsearch
from collections import defaultdict
from datetime import datetime
import time
uni_fields=['len_load',
 'packet_len',
 'tv_nsec',
 'tv_sec',
 'ip.id',
 'ip.offset',
 'ip.protocol_ip',
 'ip.tos',
 'ip.ttl',]

tcp_fields = [
 'tcp.ack_num',
 'tcp.flag',
 'tcp.sequence_num',
 'tcp.window_size',
 ]

udp_fields=['udp.len_udp',
]

icmp_fields=['icmp.code',
 'icmp.type',]




def get_last_batch_flow_repre():
    # 连接到Elasticsearch实例
    es = Elasticsearch()

    # 指定索引名称
    index_name = 'live'
    scroll_size = 1000  # 每次滚动返回的结果数量
    scroll = '1m'  # 滚动保持的时间
    while True:
        # 计算一秒钟内时间区间的epoch_second
        current_time_eps_f = datetime.now().timestamp()
        current_time_eps = int(current_time_eps_f)
        one_second_ago_eps = current_time_eps - 1

        # 构建聚合查询
        # aggregation_query = {
        # "size": 0, 
        # "query": {
        #     "bool": {
        #         "filter": [
        #             {"range": {
        #                     "tv_sec": {
        #                         "gte": one_second_ago_eps,
        #                         "lte": current_time_eps
        #                     }
        #                 }
        #             }
        #         ]
        #     }
        # },
        # "aggs": {
        #     "group_by_state": {
        #             "terms": {
        #                 "field": 'hash_val',
        #                 "size": 500
        #             }
        #         }
        #     }
        # }
        aggregation_query = {
            "size": 0,
            "query": {
                "range": {
                    "tv_sec": {
                        "gte": one_second_ago_eps,
                        "lte": current_time_eps
                    }
                }
            }
        }
        response = es.search(index=index_name, scroll=scroll, size=scroll_size, body=aggregation_query)
        
        record_counts = response['hits']['total']['value'] # 查询到的信息条数

        if record_counts == 0:
            continue
        
        sid = response['_scroll_id']

        # 保存所有的结果
        all_results = []

        # 使用while循环进行滚动查询
        while len(response['hits']['hits']) > 0:
            # response会随时改变,而['hits']['hits']这个字典地址不会
            all_results.extend(response['hits']['hits'])
            response = es.scroll(scroll_id=sid, scroll=scroll)
            sid = response['_scroll_id']

        # 清除scroll上下文
        es.clear_scroll(scroll_id=sid)

        segment_pairs = {'len_load': [None], 'packet_len': [None], 'tv_nsec': [None], 'tv_sec': [None],
                    'ip': ["id", 'offset', 'protocol_ip', 'tos', 'ttl'], 'tcp': ['ack_num', 'flag', 'sequence_num', 'window_size'],'udp':['len_udp'],'icmp':['code','type']}
        results =[]

        for segment_top in segment_pairs:
            for segment_second in segment_pairs[segment_top]:
                # 将all_results传递给res2seq函数处理
                results.append(res2seq.res2seq(segment_top, segment_second, all_results))

        flow_dict = defaultdict(list)
        for i in results:
            for j in i:
                flow_dict[j].append(i[j])

        packet_count = 100
        tcp_l_l = []
        udp_l_l=[]
        icmp_l_l=[]

        tcp_list_len =13
        udp_list_len = 10
        icmp_list_len = 11

        for flow_id in flow_dict:
            flow_i = flow_dict[flow_id]
            res_l = [] # 结果列表
            pack_count = len(flow_i[0])  # 计算包个数（也可以从其它逻辑获取）

            for field_l in flow_i: # 取出字段列表
                if pack_count >= packet_count: # 需要截断
                    res_l.extend(field_l[:packet_count])
                else:                         # 需要填充
                    res_l.extend(field_l[:pack_count-1])
                    res_l.extend(['0']*(packet_count-pack_count+1))

            if len(flow_i) == tcp_list_len:
                tcp_l_l.append(res_l)
            elif len(flow_i) == udp_list_len:
                udp_l_l.append(res_l)
            elif len(flow_i) == icmp_list_len:
                icmp_l_l.append(res_l)

        tcp_flow_array = np.array(tcp_l_l)
        udp_flow_array = np.array(udp_l_l)
        icmp_flow_array = np.array(icmp_l_l)

        np.save(f'output/tcp_flow_array{current_time_eps}.npy', tcp_flow_array)

        # 如果处理完，还没到1s后，就sleep到1s
        elapsed = datetime.now().timestamp() - current_time_eps_f
        sleep_time = 1.0 - elapsed if elapsed < 1.0 else 0
        if sleep_time > 0:
            time.sleep(sleep_time)
        break

if __name__ == '__main__':
    get_last_batch_flow_repre()