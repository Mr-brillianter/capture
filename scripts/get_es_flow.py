from elasticsearch import Elasticsearch
import json
# 连接到Elasticsearch实例
es = Elasticsearch()
print("client state:",es.info())

# 指定索引名称
index_name = 'example_analyzer'

# 指定要分组的字段名称
field_name = 'hashVal'

# 构建聚合查询
aggregation_query = {
    "aggs": {
        "group_by_state": {
            "terms": {
                "field": f"{field_name}.keyword",
                "size": 10000
            }
        }
    }
}

# 执行查询
response = es.search(index=index_name, body=aggregation_query)

with open('tmp2.json','w') as f:
    json.dump(response,f)

# # 提取聚合结果
# group_by_state = response['aggregations']['group_by_state']['buckets']
# # 打印结果
# for group in group_by_state:
#     print(f"{group['key']}: {group['doc_count']}")
