import numpy as np
from elasticsearch import Elasticsearch
import json
# 默认连接本地的Elasticsearch，端口9200
es = Elasticsearch(hosts=["http://localhost:9200"])
# print(es.info())


# 查询特定索引和 key
index_name = 'live' # 索引名称
sort_key = 'hash_val'            # 排序字段名称

# 搜索查询，获取you tcp de 文档并按 sort_key 排序

query = {
    "size": 10000,
    "query": {
        "exists": {
            "field": "tcp"   # tcp only 
        }
    },
    "sort": [
        {sort_key: {"order": "asc"}}
    ]
}

# 执行搜索查询
response = es.search(index=index_name, body=query)
with open('tmp.json','w') as f:
    json.dump(response,f)
print(response)

# # 提取结果,从_source结果中，
packet_len = [hit["_source"]['packet_len'] for hit in response["hits"]["hits"]]
ip_ttl =  [hit["_source"]['ip']['ttl'] for hit in response["hits"]["hits"]]
# # 转换为 numpy 数组
packet_len_array = np.array(packet_len)

# # 打印前10行
print(packet_len_array[:100])

