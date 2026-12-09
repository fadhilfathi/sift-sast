package com.example;

import org.springframework.kafka.annotation.KafkaListener;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
public class UserController {
    private final UserService service = new UserService();

    @GetMapping("/users")
    public String listUsers(String q) throws Exception {
        return service.executeQuery(q);
    }

    @PostMapping("/users")
    public String createUser(String name) throws Exception {
        return service.sanitizeAll(null, name);
    }

    @KafkaListener(topics = "events")
    public void onMessage(String payload) throws Exception {
        service.executeQuery(payload);
    }

    @Scheduled(fixedDelay = 5000)
    public void cleanup() {
        service.internalHelper("tick");
    }

    public static void main(String[] args) throws Exception {
        new UserService().executeQuery(args[0]);
    }
}
