import numpy as np
from elasticsearch import Elasticsearch
import json
# 默认连接本地的Elasticsearch，端口9200
es = Elasticsearch(hosts=["http://localhost:9200"])
# print(es.info())


# 查询特定索引和 key
index_name = 'unifiedPacketAttr' # 索引名称
key = 'packet_length'           # 字段名称
sort_key = 'hashVal'            # 排序字段名称

# 搜索查询，获取所有匹配文档并按 sort_key 排序
query = {
    "size": 100,
    "query": {
        "exists": {
            "field": key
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
# values = [hit["_source"][key] for hit in response["hits"]["hits"]]

# # 转换为 numpy 数组
# values_array = np.array(values)


# # 打印前10行
# print(values_array[:100])

