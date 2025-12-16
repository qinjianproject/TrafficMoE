import pandas as pd
path = "/home/qj/paper2-TrafficMoE/dataset_demo/classification_task/Web_new.json"

df = pd.read_json(path, lines=True)

df = df[df['instruction'] != "<|startsession|><|endsession|>"]
/home/qj/paper2-TrafficMoE/dataset/generation_task
df.to_json("/home/qj/paper2-TrafficMoE/dataset_demo/classification_task/Web_new_1.json", orient='records', lines=True)
