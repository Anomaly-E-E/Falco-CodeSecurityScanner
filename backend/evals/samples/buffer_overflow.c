#include <stdio.h>
#include <string.h>

void greet(char *name) {
    char buffer[16];
    strcpy(buffer, name);
    printf("Hello %s\n", buffer);
}

int main(int argc, char *argv[]) {
    greet(argv[1]);
    return 0;
}
