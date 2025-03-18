# time zone,utc ,epochtime :https://www.epochconverter.com/

# passed , but fail when too few packets and not enough to send to database.
from datetime import datetime
from elasticsearch import Elasticsearch

# 连接到Elasticsearch
es = Elasticsearch([{'host': 'localhost', 'port': 9200}])

# 获取当前时间的epoch_second
current_time_epoch_seconds = int(datetime.now().timestamp())

# 计算一秒钟前的时间的epoch_second
one_second_ago_epoch_seconds = current_time_epoch_seconds - 1

print(f'one_second_ago_epoch_seconds: {one_second_ago_epoch_seconds}/n',f'current_time_epoch_seconds{current_time_epoch_seconds}')
# 构建查询体
query_body = {
    "size": 10000,
    "query": {
        "range": {
            "tv_sec": {
                "gte": one_second_ago_epoch_seconds,
                "lte": current_time_epoch_seconds
            }
        }
    }
}

# 执行查询
response = es.search(index='live', body=query_body)
record_counts = response['hits']['total']['value'] # 查询到的信息条数
if record_counts == 0:
    pass
else:
    