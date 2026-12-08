import sys
import json

from .detection import analyze, extract, load_analyzer

name, source, policy, output = sys.argv[1:]
with open(source, "rb") as file:
    objects, partial = extract(name, file.read())
with open(policy) as file:
    rules = json.load(file)
result = {"findings": analyze(objects, rules, load_analyzer()), "partial": partial}
with open(output, "w") as file:
    json.dump(result, file)
