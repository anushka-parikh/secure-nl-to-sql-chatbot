CREATE DATABASE ecommerce_db;
USE ecommerce_db;

SHOW TABLES;
SELECT COUNT(*) FROM ecommerce;
SELECT * FROM ecommerce;
DESCRIBE ecommerce;

-- count of order_ids, customer_ids, product_ids
SELECT 
	COUNT(DISTINCT order_id),  
	COUNT(DISTINCT customer_id), 
    COUNT(DISTINCT product_id)
FROM ecommerce;

-- count of orders in each category
SELECT 
    category,
    COUNT(*) AS order_count
FROM ecommerce
GROUP BY category
ORDER BY COUNT(*) DESC;

-- average number of orders per customer
SELECT 
    COUNT(DISTINCT order_id) AS distinct_order_ids,
    COUNT(DISTINCT customer_id) AS distinct_customer_ids,
    ROUND(
        COUNT(DISTINCT order_id) * 1.0 / COUNT(DISTINCT customer_id),
        2
    ) AS avg_orders_per_customer
FROM ecommerce;

-- earlier order, latest order
SELECT 
    MIN(order_date) AS earliest_order,
    MAX(order_date) AS latest_order
FROM ecommerce;

-- count distribution of delivery time days
SELECT 
    delivery_time_days,
    COUNT(*) AS delivery_days_count
FROM ecommerce
GROUP BY delivery_time_days
ORDER BY COUNT(*) DESC;

-- price, discount, quantity, shipping cost, profit margin
SELECT 
    MIN(price) AS min_price,
    AVG(price) AS avg_price,
    MAX(price) AS max_price
FROM ecommerce;
SELECT MIN(discount), MAX(discount) FROM ecommerce;
SELECT MIN(quantity), avg(quantity), MAX(quantity) FROM ecommerce;
SELECT MIN(shipping_cost), avg(shipping_cost), MAX(shipping_cost) FROM ecommerce;
SELECT COUNT(shipping_cost) from ecommerce where shipping_cost=0;
SELECT MIN(profit_margin), avg(profit_margin), MAX(profit_margin) FROM ecommerce;
SELECT MIN(customer_age), avg(customer_age), MAX(customer_age) FROM ecommerce;

-- payment method count distribution
SELECT 
    payment_method,
    COUNT(*) AS payment_method
FROM ecommerce
GROUP BY payment_method
ORDER BY COUNT(*) DESC;

-- region count distribution
SELECT 
    region,
    COUNT(*) AS region
FROM ecommerce
GROUP BY region
ORDER BY COUNT(*) DESC;

-- returned YES/NO count distribution
SELECT 
    returned,
    COUNT(*) AS returned
FROM ecommerce
GROUP BY returned
ORDER BY COUNT(*) DESC;

-- gender count distribution
SELECT 
    customer_gender,
    COUNT(*) AS customer_gender
FROM ecommerce
GROUP BY customer_gender
ORDER BY COUNT(*) DESC;





-- TESTING

-- What are the top 5 categories by total sales?
SELECT
    category,
    SUM(total_amount) AS total_sales
FROM ecommerce
GROUP BY category
ORDER BY total_sales DESC
LIMIT 5;

-- How many orders are there in each category?
SELECT
    category,
    COUNT(DISTINCT order_id) AS order_count
FROM ecommerce
GROUP BY category
ORDER BY order_count DESC;

-- What is the average price of products in each region?
SELECT
    region,
    ROUND(AVG(price), 2) AS average_price
FROM ecommerce
GROUP BY region
ORDER BY average_price DESC;

SELECT COUNT(*) FROM ecommerce WHERE year(ORDER_DATE) = 2023;