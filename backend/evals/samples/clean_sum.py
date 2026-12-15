def average(numbers):
    if not numbers:
        return 0
    total = sum(numbers)
    return total / len(numbers)


print(average([4, 8, 15, 16, 23, 42]))
