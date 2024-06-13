from elasticsearch import Elasticsearch
import numpy as np

# 连接到 Elasticsearch
es = Elasticsearch("http://localhost:9200")

# 查询特定索引和 key
index_name = 'example_analyzer'
key = 'packet_length'
sort_key = 'hashVal'

# 搜索查询，获取所有匹配文档并按 sort_key 排序
query = {
    "size": 10000,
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

# 提取结果
values = [hit["_source"][key] for hit in response["hits"]["hits"]]

# 转换为 numpy 数组
values_array = np.array(values)


# 打印前10行
print(values_array[:10])

