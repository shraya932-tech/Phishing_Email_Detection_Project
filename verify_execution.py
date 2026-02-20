try:
    with open('verification_result.txt', 'w') as f:
        f.write('success')
    print('File written successfully')
except Exception as e:
    print(f'Error: {e}')
