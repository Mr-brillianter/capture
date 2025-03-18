from elasticsearch import Elasticsearch

# 连接Elasticsearch
es = Elasticsearch()
print("client state:",es.info())

# 指定查询参数
query_body = {
    "query": {
        "match_all": {}
    },
    "size": 100
}

# 执行查询
response = es.search(index='live', body=query_body)

print(response)
