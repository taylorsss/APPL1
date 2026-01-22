import os

def print_tree(start_path, prefix=""):
    items = sorted(os.listdir(start_path))
    for index, item in enumerate(items):
        path = os.path.join(start_path, item)
        connector = "└─ " if index == len(items) - 1 else "├─ "
        print(prefix + connector + item)
        if os.path.isdir(path):
            new_prefix = prefix + ("   " if index == len(items) - 1 else "│  ")
            print_tree(path, new_prefix)

if __name__ == "__main__":
    root_dir = os.path.dirname(os.path.abspath(__file__))
    print(f"📁 Project structure for: {root_dir}\n")
    print_tree(root_dir)
