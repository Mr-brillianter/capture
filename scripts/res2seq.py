# bug 
from collections import defaultdict

def res2seq(segment_top, segment_second,hits):
    grouped_data = defaultdict(list)

    # 遍历输入列表，根据hash_val元素进行分组
    if segment_second is None:
        for hit in hits:
            grouped_data[hit["_source"]['hash_val']].append(hit["_source"][segment_top])
    else:
        for hit in hits:
            if segment_top in hit["_source"]:
                grouped_data[hit["_source"]['hash_val']].append(hit["_source"][segment_top][segment_second])

    # 转换成普通字典，key为hash_id，value为segment_top字段列表
    result = dict(grouped_data)

    return result

if __name__ == "__main__":
    # 示例用法
    from elasticsearch import Elasticsearch
    import json
    # 连接到Elasticsearch实例
    es = Elasticsearch()
    print("client state:",es.info())
    
    # 指定索引名称
    index_name = 'live'

    # 指定要分组的字段名称
    field_name = 'hash_val'

    # 构建聚合查询
    aggregation_query = {
        "size":0,
        "aggs": {
            "group_by_state": {
                "terms": {
                    "field": field_name,
                    "size": 10000
                }
            }
        }
    }

    # 执行查询
    response = es.search(index=index_name, body=aggregation_query)

    res2seq('tcp', 'window_size',response["hits"]["hits"])
    res2seq('packet_len', None,response["hits"]["hits"])