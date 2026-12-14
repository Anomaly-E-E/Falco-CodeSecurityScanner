import pickle
from flask import Flask, request

app = Flask(__name__)

@app.route("/load", methods=["POST"])
def load_profile():
    data = request.get_data()
    profile = pickle.loads(data)
    return {"name": profile["name"]}
